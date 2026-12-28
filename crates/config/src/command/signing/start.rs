//! The rule of a start for the signed versions of the zones: which file each zone serves, and what
//! goes.
//!
//! The row of the serial witness names the committed version of a zone, and a frame of its journal
//! can name the version that comes after it. A crash can leave that version prepared, committed
//! under its old name, or answered and not committed. So the start first judges both files of each
//! zone against the row and against what it proved of the journal, and changes nothing. Then each
//! change comes after the proof that allows it: the pointer is synced, the rows are proven, the row
//! moves, and only then a file gets its name or goes.
//!
//! It asks no key and no clock. A server with no signing policy ends at its first look.

use std::cell::OnceCell;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dns_proto::Name;
use settings::live::Snapshot;
use state::{BaseRow, NewRow, SignedServe, StoreError, WitnessRow, WitnessState};
use tadoru_core::{Revision, UnixSeconds};
use zone::signed_file::{
    Base, Change, FailureClass, Header, OtherSource, SignedFile, SignedFileError,
};
use zone::{ContentDigest, Judgment, Witnessed, Zone, ZoneId, Zones};
use zone_store::signed_zones::{
    SignedUnread, Which, discard_next, read, read_header, remove_strays, set_aside, settle,
};

use super::end::is_no_version;
use super::guard::Candidate;
use super::unproven::Unproven;
use crate::command::journal::updates::{Frame, Replayed, Source};
use crate::command::witness::{Held, apex_key, witnessed_of};
use crate::command::{CommandError, Locked};

#[cfg(test)]
pub(super) mod hooks;
/// The body of the hook in a build that is no test.
#[cfg(not(test))]
pub(super) mod hooks {
    use zone_store::signed_zones::{SignedUnread, Which};

    #[inline(always)]
    pub(super) fn unread(_: Which) -> Option<SignedUnread> {
        None
    }

    #[inline(always)]
    pub(super) fn read_room() -> u64 {
        zone::MAX_SET_RECORDS as u64
    }
}

/// The first word of the reason of a zone whose signed files the start could not judge.
pub(in crate::command) const STOP_FILES: &str = "signing-files";

/// What the start did with the signed zones.
#[derive(Debug, Default)]
pub(in crate::command) struct StartSigning {
    /// Each zone that serves a signed version now.
    served: Vec<ZoneId>,
    /// Each zone that this rule stopped, with the reason. The set of the start has them.
    pub(in crate::command) stops: Vec<(ZoneId, String)>,
    /// Why a zone has no version, where only a step of the disk failed that can work later.
    unread: Option<String>,
}

impl StartSigning {
    /// Whether the start publishes for a signed zone. The reconcile of the start can have published
    /// the same revision before, with each signed zone waiting.
    pub(in crate::command) fn changes_the_publish(&self) -> bool {
        !self.served.is_empty() || !self.stops.is_empty()
    }

    /// Refuse the set where a zone has no version because a step of the disk failed, for a server that
    /// runs and tries `again`. A start serves such a set, because its other zones have no other one.
    pub(in crate::command) fn is_read(&self, again: bool) -> Result<(), CommandError> {
        match self.unread.as_ref().filter(|_| again) {
            None => Ok(()),
            Some(problem) => Err(CommandError::Storage(StoreError::Failed {
                operation: "reading the signed zones to serve them again",
                problem: problem.clone(),
            })),
        }
    }
}

/// What becomes of `signed.next`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// It stays, or nothing is there.
    Stays,
    /// It goes: no fact names it, and none can.
    Goes,
    /// It is a copy of the version that serves from `signed.zone`, and goes after that one is
    /// proven.
    Copy,
    /// It is proven wrong.
    Damaged,
}

/// The version that a zone serves, put on its source.
pub(super) struct Version {
    pub(super) zone: Zone,
    pub(super) header: Header,
    which: Which,
    /// The frame of the journal names it and the row does not yet, so the row moves.
    pub(super) moves: Option<SignedServe>,
}

/// What the rule says of one zone, before any change.
pub(super) struct Judged {
    id: ZoneId,
    apex: Name<'static>,
    key: Vec<u8>,
    pub(super) version: Option<Version>,
    next: Next,
    /// `signed.zone` is proven wrong.
    damaged: bool,
    /// The good row of the apex, as the judgment read it.
    row: Option<WitnessRow>,
    /// `signed.next` is the version of the row, or it goes because the row does not name it. The row
    /// is then proven before anything else: a power cut can leave another one than this process
    /// read.
    proves: bool,
    /// Why the zone stops, where it does more than wait for a signature.
    pub(super) stop: Option<String>,
    /// Another change owns the zone, or another stop holds it, so no other file is touched.
    left: bool,
    /// The start had no room to read its version. The room of a version that stops after that is
    /// free again, so the zone is judged once more.
    crowded: bool,
    /// The step of the disk that failed for the zone, where it can work later.
    unread: Option<String>,
    /// The disk took no write for the proof that its files need, so none of them is touched.
    unproven: bool,
}

impl Judged {
    /// Why a later look at the same zone can give another answer: a read that failed, or no room.
    pub(super) fn waits(&self) -> Option<String> {
        let no_room = "there is no room to read its signed version";
        let crowded = self.crowded.then(|| String::from(no_room));
        self.unread.clone().or(crowded)
    }

    /// Leave each file and the row as they are, and stop the zone for `reason`.
    ///
    /// A zone that another stop holds keeps the reason of that one.
    fn stopped(&mut self, reason: &str) {
        self.version = None;
        self.next = Next::Stays;
        self.damaged = false;
        self.proves = false;
        if std::mem::replace(&mut self.left, true) {
            return;
        }
        self.stop = Some(format!("{STOP_FILES}: {reason}"));
    }

    /// The write that proves the row of the zone, or that moves it, did not go in for `error`, or has no
    /// known end. Each file stays. Only a version at `signed.zone` serves: nothing gives it that name
    /// before its row is proven.
    fn has_no_proof(&mut self, error: &StoreError) {
        self.unproven = true;
        let is_committed = |version: &Version| version.which == Which::Committed;
        if self.version.as_ref().is_some_and(is_committed) {
            return;
        }
        self.unread
            .get_or_insert_with(|| format!("zone {}: {error}", self.id));
        self.stopped(&format!(
            "the disk did not take the write that proves which signed version of the zone counts: \
             {error}. Each of its files stays. Make sure that the disk is healthy and has room. The \
             server judges the zone again about once a minute, with no restart"
        ));
    }

    /// Stop the zone because the start has no room for its version.
    fn has_no_room(&mut self) {
        self.stopped(NO_ROOM);
        self.crowded = true;
    }

    /// Keep that the file `which` gave `why`.
    fn did_not_read(&mut self, which: Which, why: &dyn std::fmt::Display) {
        let unread = format!("zone {}, file {}: {why}", self.id, which.name());
        self.unread.get_or_insert(unread);
    }

    /// Whether the start changes something for `signed.next`.
    fn touches_next(&self) -> bool {
        let settles = |version: &Version| version.which == Which::Next;
        self.next != Next::Stays || self.version.as_ref().is_some_and(settles)
    }
}

/// How one file gave its version.
enum Read {
    Fits(Box<Zone>),
    /// The file is whole and was made from another source.
    OtherSource,
    Damaged,
    Foreign,
    /// The versions of this start have no room for it.
    NoRoom,
    /// Nothing is known of it now, with why.
    Unknown(String),
}

/// Why a zone stops whose version has no room in memory.
const NO_ROOM: &str = "the signed versions of this start have more records than a set of zones holds. Remove records \
     or zones that you do not need, then restart the server";

/// The header of the version `which` of `zone`. A file of another apex is a foreign one, whatever its
/// change says.
pub(super) fn header_of(
    root: &Path,
    zone: &Zone,
    which: Which,
) -> Result<Option<Header>, SignedUnread> {
    if let Some(error) = hooks::unread(which) {
        return Err(error);
    }
    match read_header(root, zone.id(), which)? {
        Some(header) if header.apex() != zone.apex() => Err(SignedUnread::File {
            path: PathBuf::from(which.name()),
            source: SignedFileError::OtherApex(header.apex().clone()),
        }),
        header => Ok(header),
    }
}

/// The version `which` of the zone `source`, read whole and put on it, where its header is still
/// `header`. `room` is the count of records that the start still takes into memory.
fn read_onto(root: &Path, source: &Zone, header: &Header, which: Which, room: &mut u64) -> Read {
    if header.records() > *room {
        return Read::NoRoom;
    }
    let file: SignedFile = match read(root, source.id(), source.apex(), which) {
        Ok(Some(file)) if file.header() == header => file,
        Ok(_) => {
            return Read::Unknown(String::from("the file changed while the start read it"));
        }
        Err(error) => match error.class() {
            FailureClass::Damaged => return Read::Damaged,
            FailureClass::Foreign => return Read::Foreign,
            FailureClass::Temporary => return Read::Unknown(error.to_string()),
        },
    };
    match file.onto(source.clone()) {
        Ok(zone) => {
            *room -= header.records();
            Read::Fits(Box::new(zone))
        }
        Err(error) => {
            let error: OtherSource = error;
            tracing::warn!(
                zone = source.id().as_str(),
                error = error.to_string(),
                "a signed version was made from other records than the zone has now"
            );
            Read::OtherSource
        }
    }
}

/// Whether `row` names the version of `header`.
pub(super) fn names(row: Option<&WitnessRow>, header: &Header) -> bool {
    let version = header.version();
    row.is_some_and(|row| {
        row.serial == version.serial
            && row.digest_version == ContentDigest::VERSION
            && row.digest == Some(version.digest.octets())
    })
}

/// Whether the version of `header` was made on the row that stands.
pub(super) fn is_on(row: Option<&WitnessRow>, header: &Header) -> bool {
    match (&header.made().base, row) {
        (Base::NoRow, None) => true,
        (
            Base::Row {
                serial,
                digest_version,
                digest,
            },
            Some(row),
        ) => (row.serial, row.digest_version, row.digest) == (*serial, *digest_version, *digest),
        _ => false,
    }
}

/// The write that moves `row` to the version of `file`, for the zone `id`.
pub(super) fn serve_of(
    (id, apex): (&ZoneId, &[u8]),
    row: Option<&WitnessRow>,
    zone: &Zone,
    header: &Header,
    judged_in: u64,
) -> SignedServe {
    let version = header.version();
    SignedServe {
        apex: apex.to_vec(),
        zone_id: String::from(id.as_str()),
        base: row.map(|row| BaseRow {
            serial: row.serial,
            digest: row.digest,
            digest_version: row.digest_version,
        }),
        row: NewRow {
            serial: version.serial,
            digest: version.digest.octets(),
            digest_version: ContentDigest::VERSION,
            expire: zone.served_soa().expire,
        },
        key: header.made().key,
        judged_in: Some(judged_in),
    }
}

/// Whether the serial witness lets the version of `header` follow `row`. A zone with no row after a
/// lost history has a stop of its own, and never comes here.
fn allows(row: Option<&WitnessRow>, header: &Header) -> bool {
    let row = match row {
        None => return true,
        Some(row) => witnessed_of(row),
    };
    let version = header.version();
    row.is_some_and(|row| {
        let judged = Witnessed::judge(
            Some(&row),
            false,
            (version.serial, version.digest),
            // The scheme and the time give only the serial of a move, and no move follows here.
            zone::SerialScheme::default(),
            std::time::SystemTime::UNIX_EPOCH,
        );
        matches!(judged, Judgment::Same | Judgment::Ahead)
    })
}

/// Why a zone stops whose version waits at `signed.next`, while `signed.zone` must stay for `why`.
fn blocked(why: &str) -> String {
    format!(
        "its signed version waits at {}, and the file {} beside it must stay: {why}. Make sure that \
         the disk is healthy. Where that file belongs to another zone or to another build, move it \
         out of the directory of the zone. Then restart the server",
        Which::Next.name(),
        Which::Committed.name(),
    )
}

/// Why a zone stops whose `signed.next` gave `error`.
fn unread(error: &dyn std::fmt::Display) -> String {
    format!(
        "its prepared signed version could not be read, and it can be the one that the zone \
         served: {error}. Make sure that the disk is healthy, then restart the server"
    )
}

/// Whether `error` says that the store does not take a version, for what it holds of the zone or for
/// one of its limits. It wrote nothing.
pub(super) fn is_refusal(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::SignedServeRefused { .. }
            | StoreError::SigningFull { .. }
            | StoreError::WitnessFull { .. }
    )
}

/// A write of the start, or the question whether the store takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wrote {
    /// The question before the writes. It writes nothing.
    Nothing,
    /// The proof, which moves only the time of a row.
    Proof,
    /// The move of the rows, after the proof.
    Moves,
}

/// Whether `found` is `judged` whole. With `is_proven` only the time can differ.
fn is_same_row(judged: Option<&WitnessRow>, found: Option<&WitnessRow>, is_proven: bool) -> bool {
    let mut judged = judged.cloned();
    if let (true, Some(judged), Some(found)) = (is_proven, &mut judged, found) {
        judged.served_at = found.served_at;
    }
    judged.as_ref() == found
}

/// Whether `found` is the row that `to` made of `judged`.
fn is_moved(judged: Option<&WitnessRow>, found: Option<&WitnessRow>, to: &SignedServe) -> bool {
    found.is_some_and(|found| {
        found.first == judged.map_or(to.row.serial, |judged| judged.first)
            && found.serial == to.row.serial
            && found.digest == Some(to.row.digest)
            && found.digest_version == to.row.digest_version
            && found.state == WitnessState::Served
            && found.zone_id.as_deref() == Some(to.zone_id.as_str())
    })
}

fn row_changed() -> StoreError {
    StoreError::Failed {
        operation: "proving the rows of the signed zones at the start",
        problem: String::from("a row changed while the start read it"),
    }
}

/// Each zone of `judged` that this rule stops, with its reason.
fn stops_of(judged: &[Judged]) -> Vec<(ZoneId, Arc<str>)> {
    judged
        .iter()
        .filter_map(|one| Some((one.id.clone(), Arc::from(one.stop.as_deref()?))))
        .collect()
}

/// Say that the version `which` of the zone `id` stays where it is and is not served.
fn waits(id: &ZoneId, which: Which, why: &dyn std::fmt::Display) {
    tracing::warn!(
        zone = id.as_str(),
        file = which.name(),
        why = why.to_string(),
        "a signed version of a zone is not served, and its file stays"
    );
}

impl Locked<'_> {
    /// Give each zone of `snapshot` with a signing policy the signed version that the row or the
    /// journal names, from what the replay of this start proved, and finish on the disk what a cut
    /// left. `snapshot` holds the stops of every other rule. A zone with no version waits for its
    /// signature.
    ///
    /// # Errors
    ///
    /// A row that does not read, or that is not the one that the start judged. What the zones served is
    /// then not known, so the start publishes nothing, and the next one judges again. A refusal of one
    /// version, and a disk that takes no write, stop only the zones that need it.
    pub(in crate::command) fn signing_start(
        &self,
        snapshot: &mut Snapshot,
        replayed: &Replayed,
        now: UnixSeconds,
    ) -> Result<StartSigning, CommandError> {
        // The witness that is open says it. Without one, the start judges no row and looks for none.
        let Some(protected) = self.witness_lock().as_ref().map(Held::protected) else {
            return Ok(StartSigning::default());
        };
        // While a name is not known, each primary is stopped, and no fact says which file counts.
        if protected.open().is_some() {
            return Ok(StartSigning::default());
        }
        let active = self.generations.current().map_err(CommandError::Invalid)?;
        let pointer = OnceCell::new();
        let mut room = hooks::read_room();
        let signed = |zone: &&Zone| Candidate::Zone(zone).is_signed();
        let mut judged: Vec<Judged> = snapshot
            .zones
            .iter()
            .filter(signed)
            .map(|zone| {
                let of = (replayed.source_of(zone.id()), snapshot.revision.value());
                self.judge_one(zone, of, &mut room, &pointer)
            })
            .collect();
        if judged.is_empty() {
            return Ok(StartSigning::default());
        }
        // The admission writes nothing, and no row moves before it ends.
        let mut zones = match self.admit(snapshot, &judged, active, now)? {
            Some(zones) => zones,
            None => self.admit_each(snapshot, &mut judged, active, now, |zone, room| {
                let of = (replayed.source_of(zone.id()), snapshot.revision.value());
                self.judge_one(zone, of, room, &pointer)
            })?,
        };
        self.prove_and_move(&mut judged, active, now)?;
        if judged.iter().any(|one| one.unproven) {
            zones = zones.with_stopped(&stops_of(&judged));
        }
        for one in &judged {
            self.finish_files(one);
        }
        snapshot.zones = Arc::new(zones);
        for one in &judged {
            let waits = (one.unproven && one.version.is_none()).then(|| Unproven {
                apex: one.apex.clone(),
                source: replayed.source_of(&one.id).clone(),
            });
            self.unsettled().put_unproven(&one.id, waits);
        }
        let served = judged.iter().filter(|one| one.version.is_some());
        let served: Vec<ZoneId> = served.map(|one| one.id.clone()).collect();
        for id in &served {
            self.unsettled().is_served(id);
        }
        let stops: Vec<_> = judged
            .iter()
            .filter_map(|one| Some((one.id.clone(), one.stop.clone()?)))
            .collect();
        for (zone, reason) in &stops {
            tracing::error!(
                zone = zone.as_str(),
                reason = reason.as_str(),
                "the zone is stopped"
            );
        }
        let unread = judged
            .iter_mut()
            .filter(|one| one.version.is_none())
            .find_map(|one| one.unread.take());
        Ok(StartSigning {
            served,
            stops,
            unread,
        })
    }

    /// [`Locked::judge_version`] of `zone`, from its source and the running revision. A power cut must
    /// not bring back an older pointer beside a row or a file that moved on. So a zone with
    /// something at `signed.next` stops where the pointer is not durable. `pointer` holds the answer
    /// of its one sync.
    fn judge_one(
        &self,
        zone: &Zone,
        (source, revision): (&Source, u64),
        room: &mut u64,
        pointer: &OnceCell<Result<(), String>>,
    ) -> Judged {
        let mut one = self.judge_version(zone, source, revision, room);
        // Each rule that lets a file go first found that the row does not name it.
        one.proves |= one.next == Next::Goes;
        if one.touches_next() {
            let synced = pointer.get_or_init(|| {
                let synced = self.generations.sync_pointer();
                synced.map_err(|error| CommandError::Invalid(error).logged().to_string())
            });
            if let Err(error) = synced {
                one.unread.get_or_insert_with(|| error.clone());
                one.stopped(&format!(
                    "the pointer to the running generation could not be made durable at the start: \
                     {error}. Make sure that the disk is healthy, then restart the server"
                ));
            }
        }
        one
    }

    /// Judge `zone`, which a start stopped, once more by its source `source` of now and the running
    /// revision. It changes nothing.
    pub(super) fn judge_again(&self, zone: &Zone, source: &Source, revision: Revision) -> Judged {
        self.judge_version(zone, source, revision.value(), &mut hooks::read_room())
    }

    /// Judge `zone`, whose change of keys did not end at this start. Its row did not move, so the
    /// version of the row serves on, and a later try of the change gives the new one. Each file
    /// stays. A zone that no version was served of waits for its first signature.
    fn judge_beside_keys(&self, zone: &Zone, judged: &mut Judged, room: &mut u64) {
        if judged.left {
            return;
        }
        let root = &self.roots.state.path;
        let row = {
            let held = self.witness_lock();
            held.as_ref()
                .and_then(|held| held.row_at(&judged.key).cloned())
        };
        let was_served = self.protected().was_served_signed(zone.apex());
        let found = match header_of(root, zone, Which::Committed) {
            Ok(None) if was_served => Some(Err(String::from("its file is gone"))),
            Ok(None) => None,
            Ok(Some(header)) if names(row.as_ref(), &header) => Some(
                match read_onto(root, zone, &header, Which::Committed, room) {
                    Read::NoRoom => return judged.has_no_room(),
                    Read::Fits(zone) => Ok((zone, header)),
                    Read::Unknown(why) => Err(why),
                    Read::OtherSource | Read::Damaged | Read::Foreign => {
                        Err(String::from("it is damaged, or it is of other records"))
                    }
                },
            ),
            Ok(Some(_)) => Some(Err(String::from("the row of the zone names another one"))),
            Err(error) => Some(Err(error.to_string())),
        };
        match found {
            None => {}
            Some(Ok((zone, header))) => {
                judged.version = Some(Version {
                    zone: *zone,
                    header,
                    which: Which::Committed,
                    moves: None,
                });
            }
            Some(Err(why)) => {
                return judged.stopped(&format!(
                    "a change of its keys did not end at this start, and its signed version of \
                     before does not serve: {why}. Each of its files stays. Correct the cause that \
                     the log names, and restart the server"
                ));
            }
        }
        judged.left = true;
    }

    /// Judge both files of `zone`, whose source is `source`, and change nothing.
    fn judge_version(&self, zone: &Zone, source: &Source, revision: u64, room: &mut u64) -> Judged {
        let root = &self.roots.state.path;
        let (id, apex) = (zone.id(), zone.apex());
        let key = apex_key(apex);
        let mut judged = Judged {
            id: id.clone(),
            apex: apex.clone(),
            key: key.clone(),
            version: None,
            next: Next::Stays,
            damaged: false,
            row: None,
            proves: false,
            stop: None,
            // Another stop holds the zone, such as a hold.
            left: zone.explicit_stop().is_some(),
            crowded: false,
            unread: None,
            unproven: false,
        };
        let (row, is_past) = {
            let held = self.witness_lock();
            let held = held.as_ref();
            (
                held.and_then(|held| held.row_at(&key).cloned()),
                held.is_some_and(|held| held.is_past_bound(&key)),
            )
        };
        judged.row = row.clone();
        // The owner of an open change, or of a cleanup, ends it. Until then each file can be its.
        if self.protected().is_changing(apex) {
            if self.unsettled().keys_of(id).is_some() {
                self.judge_beside_keys(zone, &mut judged, room);
                return judged;
            }
            judged.stopped(
                "a change of its signing did not end at this start, so each of its files stays. The \
                 log says why. Correct that cause, and the server goes on with the change by \
                 itself. If this build does not know the change, restart the server with the build \
                 that knows it",
            );
            return judged;
        }
        // The witness stops the zone until its history is repaired, and only then a row says which
        // file counts.
        if is_past {
            judged.stopped(&format!(
                "its serials are past the bound, so each of its files stays. Stop the server, run \
                 `tadoru zone witness reset {apex}`, then start the server"
            ));
            return judged;
        }
        let row = row.as_ref();
        let next = header_of(root, zone, Which::Next);
        // A release that its row does not name did not happen, whoever holds the zone now, and the
        // next release needs its name.
        let is_dropped_release = |header: &Header| {
            matches!(header.made().change, Change::Release { .. }) && !names(row, header)
        };
        if judged.left {
            if let Ok(Some(header)) = &next
                && is_dropped_release(header)
            {
                judged.next = Next::Goes;
            }
            return judged;
        }
        judged.proves = matches!(&next, Ok(Some(header)) if names(row, header));
        let (last, content) = match source {
            Source::Accepted {
                journal,
                end,
                source,
            } => (end.last.map(|last| (*journal, last)), *source),
            Source::NoJournal { source } => (None, *source),
            Source::Unknown => {
                judged.stopped(
                    "nothing proves what the journal of the zone holds, so each of its files stays. \
                     The log says why. Correct that cause, then restart the server",
                );
                return judged;
            }
        };
        // Why nothing can take the name of `signed.zone`.
        let mut keeps: Option<String> = None;
        match header_of(root, zone, Which::Committed) {
            Ok(Some(header)) if names(row, &header) => {
                match read_onto(root, zone, &header, Which::Committed, room) {
                    Read::Fits(zone) => {
                        judged.version = Some(Version {
                            zone: *zone,
                            header,
                            which: Which::Committed,
                            moves: None,
                        });
                    }
                    Read::Damaged => judged.damaged = true,
                    Read::NoRoom => {
                        judged.has_no_room();
                        return judged;
                    }
                    Read::Unknown(why) => {
                        waits(id, Which::Committed, &why);
                        judged.did_not_read(Which::Committed, &why);
                        keeps = Some(why);
                    }
                    Read::OtherSource => {}
                    Read::Foreign => keeps = Some(String::from("this build does not read it")),
                }
            }
            Ok(_) => {}
            Err(error) if error.class() == FailureClass::Damaged => judged.damaged = true,
            Err(error) => {
                waits(id, Which::Committed, &error);
                if error.class() == FailureClass::Temporary && !is_no_version(&error) {
                    judged.did_not_read(Which::Committed, &error);
                }
                // The rename refuses by itself to go over a link or a directory, and the version
                // then serves from memory.
                keeps = (!is_no_version(&error)).then(|| error.to_string());
            }
        }
        let header = match next {
            Ok(Some(header)) => header,
            Ok(None) => return judged,
            Err(error) => {
                match error.class() {
                    FailureClass::Damaged => judged.next = Next::Damaged,
                    // No server writes a link or a directory there, so it is no version of the row.
                    FailureClass::Temporary if !is_no_version(&error) => {
                        judged.did_not_read(Which::Next, &error);
                        judged.stopped(&unread(&error));
                    }
                    FailureClass::Temporary | FailureClass::Foreign => {
                        waits(id, Which::Next, &error);
                    }
                }
                return judged;
            }
        };
        let is_named = names(row, &header);
        if is_named && judged.version.is_some() {
            judged.next = Next::Copy;
            return judged;
        }
        let made = &header.made().change;
        if !is_named {
            // No later start can use what goes here: its frame is not in the journal, or it is not
            // made on the row and the records that stand.
            let goes = match made {
                Change::Journal { .. } => {
                    last.is_none()
                        || Frame::of(made) != last
                        || judged.version.is_some()
                        || !is_on(row, &header)
                        || header.source() != content
                }
                Change::Renewal | Change::Release { .. } => true,
                // Only its decision says what becomes of it.
                Change::Decision { .. } => return judged,
            };
            if goes {
                judged.next = Next::Goes;
                return judged;
            }
            if !allows(row, &header) {
                waits(
                    id,
                    Which::Next,
                    &"the serial witness does not allow its serial",
                );
                return judged;
            }
        }
        match read_onto(root, zone, &header, Which::Next, room) {
            Read::Fits(_) if keeps.is_some() => {
                judged.stopped(&blocked(keeps.as_deref().unwrap_or_default()));
            }
            Read::Fits(zone) => {
                let moves =
                    (!is_named).then(|| serve_of((id, &key), row, &zone, &header, revision));
                judged.version = Some(Version {
                    zone: *zone,
                    header,
                    which: Which::Next,
                    moves,
                });
            }
            Read::OtherSource if !is_named => judged.next = Next::Goes,
            Read::Damaged => judged.next = Next::Damaged,
            Read::NoRoom => judged.has_no_room(),
            Read::Unknown(why) => {
                judged.did_not_read(Which::Next, &why);
                judged.stopped(&unread(&why));
            }
            Read::OtherSource | Read::Foreign => {}
        }
        judged
    }

    /// `zones` with `versions` in it, where the set then keeps each rule, or the rule that it breaks.
    pub(super) fn checked(
        &self,
        snapshot: &Snapshot,
        zones: &Zones,
        versions: Vec<Arc<Zone>>,
    ) -> Result<Zones, String> {
        let set = zones
            .with_shared_zones(versions)
            .map_err(|error| error.to_string())?;
        settings::cross_file::check_zones(
            &self.roots.config.path,
            Some(&snapshot.node),
            &snapshot.server,
            &set,
            &snapshot.stubs,
        )
        .map_err(|error| error.to_string())?;
        Ok(set)
    }

    /// Why the store does not take `moves` together, or `None` where it does. It writes nothing.
    pub(super) fn refusal_of(
        &self,
        moves: &[SignedServe],
        active: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Option<StoreError>, CommandError> {
        if moves.is_empty() {
            return Ok(None);
        }
        let held = self.witness_lock();
        let Some(held) = held.as_ref() else {
            return Ok(None);
        };
        let active = active.map(Revision::value);
        match held.on_signing(active, |store, basis| store.would_serve(moves, basis, now)) {
            Ok(()) => Ok(None),
            Err(error) if is_refusal(&error) => Ok(Some(error)),
            Err(error) => Err(error.into()),
        }
    }

    /// What a write of the start gave, or the error of a disk that did not take it. Such a write can have
    /// no known end, and an earlier read says nothing of the store that stands. So the rows of `judged`
    /// are read again, and each one is still the one that the start judged. Only the move of the rows can
    /// have made the one that the start moves it to.
    ///
    /// # Errors
    ///
    /// Each other error of the write, a read that fails, and a row that changed.
    fn or_no_write<T>(
        &self,
        (wrote, done): (Wrote, Result<T, StoreError>),
        judged: &[Judged],
    ) -> Result<Result<T, StoreError>, StoreError> {
        let error = match done {
            Err(error @ StoreError::Unwritten { .. }) => error,
            done => return done.map(Ok),
        };
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut() else {
            return Err(error);
        };
        held.reload()?;
        let stands = |one: &Judged| {
            let (was, found) = (one.row.as_ref(), held.row_at(&one.key));
            let moves = (one.version.as_ref()).and_then(|version| version.moves.as_ref());
            is_same_row(was, found, wrote != Wrote::Nothing && one.proves)
                || (wrote == Wrote::Moves && moves.is_some_and(|to| is_moved(was, found, to)))
        };
        match judged.iter().all(stands) {
            true => Ok(Err(error)),
            false => Err(row_changed()),
        }
    }

    /// [`Locked::refusal_of`], or the error of a disk that takes no write, by [`Locked::or_no_write`].
    fn refused_or_unwritten(
        &self,
        moves: &[SignedServe],
        judged: &[Judged],
        active: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Result<Option<StoreError>, StoreError>, CommandError> {
        match self.refusal_of(moves, active, now) {
            Err(CommandError::Storage(error)) => {
                Ok(self.or_no_write((Wrote::Nothing, Err(error)), judged)?)
            }
            refused => refused.map(Ok),
        }
    }

    /// The set that the start serves: `snapshot` with each version of `judged`, where each one was
    /// read, the set keeps each rule with all of them, and the store takes all of them.
    fn admit(
        &self,
        snapshot: &Snapshot,
        judged: &[Judged],
        active: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Option<Zones>, CommandError> {
        if judged.iter().any(|one| one.crowded) {
            return Ok(None);
        }
        let base = snapshot.zones.with_stopped(&stops_of(judged));
        let versions: Vec<&Version> = judged
            .iter()
            .filter_map(|one| one.version.as_ref())
            .collect();
        if versions.is_empty() {
            return Ok(Some(base));
        }
        let moves: Vec<SignedServe> = versions
            .iter()
            .filter_map(|one| one.moves.clone())
            .collect();
        // A disk that takes no write fails here too, and then each zone hears it alone.
        if !matches!(
            self.refused_or_unwritten(&moves, judged, active, now)?,
            Ok(None)
        ) {
            return Ok(None);
        }
        let zones = versions
            .iter()
            .map(|one| Arc::new(one.zone.clone()))
            .collect();
        Ok(self.checked(snapshot, &base, zones).ok())
    }

    /// [`Locked::admit`] where not all versions go in together: `judge` reads them again, one at a
    /// time, with the room that the versions before it left. A version takes room only where the set
    /// and the store take it too. So one that is refused leaves its room to the next one, whatever
    /// refused it, and one that does not fit now fits after no other. Each zone whose version is
    /// refused stops alone, and its files and its row stay.
    fn admit_each(
        &self,
        snapshot: &Snapshot,
        judged: &mut [Judged],
        active: Option<Revision>,
        now: UnixSeconds,
        judge: impl Fn(&Zone, &mut u64) -> Judged,
    ) -> Result<Zones, CommandError> {
        let mut waiting: Vec<(ZoneId, Arc<str>)> = Vec::new();
        let mut again = Vec::new();
        for (at, one) in judged.iter_mut().enumerate() {
            if one.version.take().is_some() || one.crowded {
                one.stop = None;
                again.push(at);
                waiting.push((
                    one.id.clone(),
                    Arc::from("its signed version is not admitted yet"),
                ));
            }
        }
        // A zone that no version is admitted for yet counts by its name alone, as it does where it
        // stops: its records with no signature must not take the room of another version.
        let mut set = snapshot
            .zones
            .with_stopped(&stops_of(judged))
            .with_stopped(&waiting);
        let mut left = hooks::read_room();
        let mut moves: Vec<SignedServe> = Vec::new();
        for at in again {
            let Some(one) = judged.get_mut(at) else {
                continue;
            };
            let Some(source) = snapshot.zones.iter().find(|zone| *zone.id() == one.id) else {
                continue;
            };
            let mut room = left;
            *one = judge(source, &mut room);
            let Some(version) = &one.version else {
                if one.stop.is_none() {
                    one.stopped(
                        "its files changed while the start read them. Make sure that no other \
                         program writes the state root, then restart the server",
                    );
                }
                continue;
            };
            let with = match self.checked(snapshot, &set, vec![Arc::new(version.zone.clone())]) {
                Ok(with) => with,
                Err(reason) => {
                    one.stopped(&format!(
                        "its signed version does not fit into the set of zones: {reason}. Correct \
                         that cause, then restart the server"
                    ));
                    continue;
                }
            };
            if let Some(write) = version.moves.clone() {
                moves.push(write);
                let refused = self.refused_or_unwritten(&moves, judged, active, now)?;
                let Some(one) = judged.get_mut(at) else {
                    continue;
                };
                match refused {
                    Ok(None) => {}
                    Ok(Some(error)) => {
                        moves.pop();
                        one.stopped(&format!(
                            "its signed version cannot be served: {error}. Correct that cause, then \
                             restart the server"
                        ));
                        continue;
                    }
                    Err(error) => {
                        moves.pop();
                        one.has_no_proof(&error);
                        continue;
                    }
                }
            }
            (set, left) = (with, room);
        }
        Ok(set.with_stopped(&stops_of(judged)))
    }

    /// Prove the rows that decide over a `signed.next`, and then move the row of each version that
    /// only its frame names, all in one write. The store said before that it takes them. Where the disk
    /// takes one of the two writes not, or nothing says it, only the zones of that write have no proof.
    ///
    /// # Errors
    ///
    /// Each other error: it says that what stands there changed.
    fn prove_and_move(
        &self,
        judged: &mut [Judged],
        active: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<(), CommandError> {
        let keys: Vec<Vec<u8>> = (judged.iter().filter(|one| one.proves))
            .map(|one| one.key.clone())
            .collect();
        if !keys.is_empty() {
            let proved = self.on_store(active, |store, basis| store.prove_rows(&keys, basis, now));
            match self.or_no_write((Wrote::Proof, proved), judged)? {
                Ok(rows) => {
                    let before = judged.iter().filter(|one| one.proves).map(|one| &one.row);
                    let is_same = |(was, found): (&Option<_>, &Option<_>)| {
                        is_same_row(was.as_ref(), found.as_ref(), true)
                    };
                    if !before.zip(&rows).all(is_same) {
                        return Err(row_changed().into());
                    }
                }
                Err(error) => (judged.iter_mut().filter(|one| one.proves))
                    .for_each(|one| one.has_no_proof(&error)),
            }
        }
        let moves = |one: &Judged| one.version.as_ref()?.moves.clone();
        let writes: Vec<SignedServe> = judged.iter().filter_map(moves).collect();
        if !writes.is_empty() {
            let moved = self.on_store(active, |store, basis| {
                store.serve_signed(&writes, basis, now)
            });
            if let Err(error) = self.or_no_write((Wrote::Moves, moved), judged)? {
                (judged.iter_mut().filter(|one| moves(one).is_some()))
                    .for_each(|one| one.has_no_proof(&error));
            }
        }
        Ok(())
    }

    /// Give the version of `one` its name, and take away what no fact names. Where a step fails, the
    /// zone serves from memory, because its version was read whole, and the file waits for the next
    /// start.
    pub(super) fn finish_files(&self, one: &Judged) {
        let root = &self.roots.state.path;
        let waits = |step: &str, error: &dyn std::fmt::Display| {
            tracing::warn!(
                zone = one.id.as_str(),
                step,
                error = error.to_string(),
                "a file of a signed zone waits for the next start"
            );
        };
        if one.unproven {
            return waits("prove its row", &"the disk took no write for that");
        }
        if one.damaged {
            match set_aside(root, &one.id, Which::Committed) {
                Ok(_) => tracing::error!(
                    zone = one.id.as_str(),
                    "the committed signed version of a zone is damaged, so it went aside"
                ),
                Err(error) => return waits("move the damaged version aside", &error),
            }
        }
        if let Some(version) = &one.version
            && let Err(error) = settle(root, &one.id, &one.apex, &version.header)
        {
            return waits("give the version its name", &error);
        }
        match one.next {
            Next::Stays => {}
            Next::Goes | Next::Copy => match discard_next(root, &one.id) {
                Ok(_) => tracing::info!(
                    zone = one.id.as_str(),
                    "a prepared signed version that is of no more use went"
                ),
                Err(error) => return waits("delete the prepared version", &error),
            },
            Next::Damaged => match set_aside(root, &one.id, Which::Next) {
                Ok(_) => tracing::error!(
                    zone = one.id.as_str(),
                    "the prepared signed version of a zone is damaged, so it went aside"
                ),
                Err(error) => return waits("move the damaged prepared version aside", &error),
            },
        }
        if !one.left
            && let Err(error) = remove_strays(root, &one.id)
        {
            waits("delete the temporary files", &error);
        }
    }
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
pub(super) mod tests;
