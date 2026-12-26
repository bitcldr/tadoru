//! New signatures for a zone that this server signs.
//!
//! A renewal makes a version of the records that the zone has now, writes it as `signed.next`,
//! moves the row of the serial witness to it, and then publishes it. The write of the row is what
//! commits the version. A cut before it leaves a file that no fact names, and the next start deletes
//! that file. A cut after it leaves a version that the next start serves.
//!
//! The run holds the lock of the applier from its first read to its publication. So no other
//! writer changes the zone, the running revision or a file meanwhile. No query waits for it.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use dns_proto::Serial;
use settings::live::{Live, Snapshot};
use state::{SignedServe, StoreError, WitnessRow};
use tadoru_core::{Revision, UnixSeconds};
use zone::signed_file::{Change, FailureClass, Header, Made, VersionId};
use zone::{SigningPolicy, Zone, ZoneId, Zones};
use zone_store::signed_zones::{
    PrepareError, SignedUnread, Which, discard_next, prepare, read, read_header, set_aside, settle,
};
use zone_store::zone_clock::{Ask, NoSigning, SharedClock, SigningTime};

use super::guard::Candidate;
use super::published::Published;
use super::start::{header_of, is_on, is_refusal, names};
use super::unsettled::{Open, RowWork};
use super::version::{NewVersion, NotMade, Sources, VersionRun};
use super::walk::Waits;
use crate::command::applying::Purpose;
use crate::command::copies::served_zone;
use crate::command::journal::updates::{Frame, Source};
use crate::command::witness::lists::PublishedAs;
use crate::command::witness::{apex_key, system_time};
use crate::command::{KeyFileFault, Locked, ZonesHandle};

/// How a renewal ended.
#[derive(Debug)]
pub enum Renewed {
    /// No signature is due and no record changed, so the zone serves what it served.
    Same,
    /// The zone serves a new version with this serial.
    Moved { serial: Serial },
    /// There is no new version, and the zone serves what it served.
    Refused(NotRenewed),
    /// A write or a read did not end, with why. The zone serves what it served, and a later call
    /// goes on.
    Waits(String),
}

/// Why there is no new version of a zone.
#[derive(Debug, thiserror::Error)]
pub enum NotRenewed {
    #[error("no zone of this id with a signing policy runs")]
    NotSigned,
    #[error("the zone is stopped: {0}")]
    Stopped(Arc<str>),
    #[error("the facts of its signing are lost, or a change of its signing did not end")]
    NotSettled,
    #[error("the zone has no key file")]
    NoKeys,
    #[error("its key file does not read: {0}")]
    Keys(KeyFileFault),
    /// Another key file stands than the one that the zone was last served with.
    #[error("its key file is not the one that the zone was last served with")]
    KeyChanged,
    #[error("{0}")]
    Clock(NoSigning),
    /// The clock of the zones stopped with the server, or after a panic.
    #[error("the clock of the zones does not run")]
    ClockStopped,
    #[error("the set of zones has no room for the signed zone: {0}")]
    NoRoom(String),
    #[error("{0}")]
    NotMade(#[from] NotMade),
    #[error("the signed zone does not fit into the set of zones: {0}")]
    NotTaken(String),
    #[error("{0}")]
    File(String),
    /// The store holds something of the zone that does not allow the version. It wrote nothing.
    #[error("{0}")]
    Store(StoreError),
}

/// Why a step gave nothing more to do.
enum End {
    Refused(NotRenewed),
    Waits(String),
}

impl<T: Into<Waits>> From<T> for End {
    fn from(error: T) -> Self {
        let Waits(why) = error.into();
        Self::Waits(why)
    }
}

fn refused<T>(why: NotRenewed) -> Result<T, End> {
    Err(End::Refused(why))
}

fn waits<T>(why: impl Into<String>) -> Result<T, End> {
    Err(End::Waits(why.into()))
}

/// What the renewal read of its zone.
struct Read {
    published: Arc<Snapshot>,
    zone: Arc<Zone>,
    policy: SigningPolicy,
    row: Option<WitnessRow>,
    /// The revision that the pointer names, which is the one that serves.
    active: Option<Revision>,
}

impl ZonesHandle<'_> {
    /// Give the signed zone `id` the signatures that are due by `clock`, and publish them. Where no
    /// signature is due, it writes nothing. It first ends what an earlier call left open. It signs
    /// and writes on the thread of its caller, so an async caller takes a blocking one.
    pub fn renew_signatures(self, id: &ZoneId, clock: &SharedClock) -> Renewed {
        let applying = match self.manager.hold_for(Purpose::Write) {
            Ok(applying) => applying,
            Err(shut) => {
                let error = crate::command::CommandError::from(shut);
                return Renewed::Waits(error.logged().to_string());
            }
        };
        match applying.locked().renew(id, clock) {
            Ok(renewed) => renewed,
            Err(End::Refused(why)) => Renewed::Refused(why),
            Err(End::Waits(why)) => Renewed::Waits(why),
        }
    }

    /// Try again each write of a signed version that has no known end.
    pub fn settle_signed_versions(self) {
        let Ok(applying) = self.manager.hold_for(Purpose::Write) else {
            // The next call or the next start tries it.
            return;
        };
        let locked = applying.locked();
        for id in locked.unsettled().zones() {
            if let Err(End::Waits(why)) = locked.settle_open(&id) {
                tracing::warn!(
                    zone = id.as_str(),
                    why,
                    "a write of a signed version still waits"
                );
            }
        }
    }
}

impl Locked<'_> {
    fn renew(&self, id: &ZoneId, clock: &SharedClock) -> Result<Renewed, End> {
        let Some(live) = &self.live else {
            return refused(NotRenewed::NotSigned);
        };
        self.settle_open(id)?;
        let read = self.read_signed(live, id)?;
        let is_filed = self.settle_next(&read)?;
        let keys = self.keys_of(&read)?;

        let zone = &read.zone;
        let served_until = zone.signature_times(system_time(self.wall_now()));
        let newest_inception = served_until.map(|times| times.newest_inception);
        let at = self.signing_time(clock, newest_inception, &[], Ok)?;
        let sources = Sources {
            zone,
            row: read.row.as_ref(),
            keys: &keys,
            policy: &read.policy,
            scheme: zone
                .overrides()
                .serial()
                .unwrap_or_else(|| read.published.server.zone_defaults().serial()),
            is_filed,
        };
        let size = sources.size().map_err(not_made)?;
        // Each refusal that needs no signature comes before the first one.
        let room = read.published.zones.room_for_version(id, size.records);
        if let Err(error) = room {
            return refused(NotRenewed::NoRoom(error.to_string()));
        }
        if !self.unsettled().takes_a_row() {
            return waits("too many signed zones wait for the write of their row");
        }
        let stops = || self.closing.load(Ordering::SeqCst);
        let made = sources.make(Change::Renewal, &at, &size, &stops);
        let version = match made.map_err(not_made)? {
            VersionRun::Same => return Ok(Renewed::Same),
            VersionRun::New(version) => version,
        };
        // Judged before the file and the row, so no version is committed that cannot serve.
        let set = self.set_of(&read.published, &version.zone);
        let set = set.map_err(|error| End::Refused(NotRenewed::NotTaken(error)))?;

        let header = self.write_next(&version)?;
        let serve = version.serve(read.row.as_ref(), read.active.map(Revision::value));
        let work = RowWork {
            version: Arc::clone(&version.zone),
            header,
            base: read.row.clone(),
            source: Arc::clone(zone),
        };
        self.commit(&version, serve, work, (clock, newest_inception, at))?;
        let serial = version.encoded.version().serial;
        self.put_in_force(live, set, &version.zone);
        tracing::info!(
            zone = id.as_str(),
            serial = serial.value(),
            "a signed zone has new signatures"
        );
        Ok(Renewed::Moved { serial })
    }

    /// The zone `id` as it serves, with its row and its policy, where nothing holds it.
    fn read_signed(&self, live: &Live, id: &ZoneId) -> Result<Read, End> {
        let published = live.snapshot();
        let Some(zone) = shared(&published, id).filter(|zone| Candidate::Zone(zone).is_signed())
        else {
            return refused(NotRenewed::NotSigned);
        };
        let Some(policy) = zone.overrides().signing().cloned() else {
            return refused(NotRenewed::NotSigned);
        };
        if let Some(reason) = zone.explicit_stop() {
            return refused(NotRenewed::Stopped(Arc::from(reason)));
        }
        let active = self.generations.current()?;
        if active != Some(published.revision) {
            return waits("another revision serves than the one that the pointer names");
        }
        let held = self.witness_lock();
        let Some(held) = held.as_ref() else {
            return waits("the serial witness is not open");
        };
        if held.is_behind() {
            return waits("the rows of the serial witness were not read after their last write");
        }
        let protected = held.protected();
        if !protected.knows_each_name() || !protected.is_settled(zone.apex()) {
            return refused(NotRenewed::NotSettled);
        }
        let row = held.row_at(&apex_key(zone.apex())).cloned();
        Ok(Read {
            zone: Arc::clone(zone),
            policy,
            row,
            active,
            published: Arc::clone(&published),
        })
    }

    /// The key file of the zone, where it is the one that the zone was last served with.
    fn keys_of(&self, read: &Read) -> Result<signer::KeyFile, End> {
        let Some(open) = &self.key_files else {
            return refused(NotRenewed::NoKeys);
        };
        let fault = |fault| End::Refused(NotRenewed::Keys(fault));
        let files = open().map_err(fault)?;
        let (id, apex) = (read.zone.id(), read.zone.apex());
        let Some(keys) = files.read(id, apex).map_err(fault)? else {
            return refused(NotRenewed::NoKeys);
        };
        let held = self.witness_lock();
        let served = held.as_ref().map(|held| held.protected().served_key(apex));
        match served.flatten() {
            Some(served) if served != keys.identity() => refused(NotRenewed::KeyChanged),
            _ => Ok(keys),
        }
    }

    /// Ask `clock` for a time of a signature and run `f` with it under the lock of the clock.
    fn signing_time<T>(
        &self,
        clock: &SharedClock,
        newest_inception: Option<std::time::SystemTime>,
        since: &[SigningTime],
        f: impl FnOnce(SigningTime) -> Result<T, End>,
    ) -> Result<T, End> {
        let ask = Ask {
            newest_inception,
            since,
        };
        let done = clock.with_signing_time(ask, |moment| match moment.signing {
            Ok(at) => f(at),
            Err(why) => refused(NotRenewed::Clock(why)),
        });
        done.unwrap_or_else(|_| refused(NotRenewed::ClockStopped))
    }

    /// End what stands at `signed.next` before a new version takes the name, and say whether
    /// `signed.zone` is the version of the row.
    fn settle_next(&self, read: &Read) -> Result<bool, End> {
        let root = &self.roots.state.path;
        let (id, apex) = (read.zone.id(), read.zone.apex());
        let next = match header_of(root, &read.zone, Which::Next) {
            Ok(next) => next,
            Err(error) => match error.class() {
                FailureClass::Damaged => {
                    set_aside(root, id, Which::Next).map_err(SignedUnread::from)?;
                    tracing::error!(
                        zone = id.as_str(),
                        "the prepared signed version of a zone is damaged, so it went aside"
                    );
                    None
                }
                FailureClass::Foreign => {
                    return refused(NotRenewed::File(format!(
                        "the prepared version of the zone is one of another build or another zone, \
                         so it stays: {error}. Move the file {} out of the directory of the zone",
                        Which::Next.name()
                    )));
                }
                FailureClass::Temporary => return Err(error.into()),
            },
        };
        if let Some(header) = next {
            let row = self.proven_row(apex, read.active)?;
            if !same_row(row.as_ref(), read.row.as_ref()) {
                return waits("the row of the zone changed while its files were read");
            }
            if names(row.as_ref(), &header) {
                settle(root, id, apex, &header).map_err(|error| End::Waits(error.to_string()))?;
            } else if header.made().change == Change::Renewal {
                // A renewal commits by its row alone, and nothing waits for this one.
                discard_next(root, id).map_err(SignedUnread::from)?;
            } else if self.is_covered(id, &header, row.as_ref()) {
                // The new version has the frame that this one was made for.
                discard_next(root, id).map_err(SignedUnread::from)?;
            } else {
                return waits("a prepared version of another change stands beside the zone");
            }
        }
        match header_of(root, &read.zone, Which::Committed) {
            Ok(header) => Ok(header.is_some_and(|header| names(read.row.as_ref(), &header))),
            Err(error) if error.class() == FailureClass::Damaged => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Whether `header` is a version of the last frame that the start proved, made on `row`. The
    /// zone in memory has that frame.
    fn is_covered(&self, id: &ZoneId, header: &Header, row: Option<&WitnessRow>) -> bool {
        let start = self.unsettled().start();
        let source = start.as_ref().map(|start| start.source_of(id));
        let Some(Source::Accepted { journal, end, .. }) = source else {
            return false;
        };
        let last = end.last.map(|last| (*journal, last));
        last.is_some() && Frame::of(&header.made().change) == last && is_on(row, header)
    }

    /// The row at `apex` as a power cut leaves it, with a pointer that a power cut leaves too.
    fn proven_row(
        &self,
        apex: &dns_proto::Name<'_>,
        active: Option<Revision>,
    ) -> Result<Option<WitnessRow>, End> {
        self.generations.sync_pointer()?;
        let now = UnixSeconds::new(self.wall_now());
        let keys = [apex_key(apex)];
        let rows = self.on_store(active, |store, basis| store.prove_rows(&keys, basis, now))?;
        Ok(rows.into_iter().next().flatten())
    }

    /// Say what the zone `id` owes now, and leave the room of each version that waits for its row.
    fn owe(&self, id: &ZoneId, open: Option<Open>) {
        self.unsettled().put(id, open);
        self.leave_room_but(None);
    }

    /// Leave room in each set for the versions that wait for their row, but for the one of `but`.
    fn leave_room_but(&self, but: Option<&ZoneId>) {
        if let Some(live) = &self.live {
            let records = self.unsettled().records_but(but);
            live.record_reserve().set_pending(records);
        }
    }

    /// End each command and each change of records that the version of the zone `id` serves now. Its
    /// source has every frame that the start proved.
    fn end_what_serves(&self, live: &Live) {
        let Some(start) = self.unsettled().start() else {
            return;
        };
        let snapshot = live.snapshot();
        let published = Published::of(&start, &snapshot.zones);
        let revision = snapshot.revision.value();
        // A zone that this stops says so in its own log line, and stays stopped.
        self.settle_recovering(&start, revision, &published);
        self.end_commands(&published, UnixSeconds::new(self.wall_now()));
    }

    /// The set of `published` with `version` in it.
    fn set_of(&self, published: &Snapshot, version: &Arc<Zone>) -> Result<Zones, String> {
        self.checked(published, &published.zones, vec![Arc::clone(version)])
    }

    /// Write `version` as `signed.next`, and make the pointer durable that its row will stand
    /// beside. Where a step fails, the file of this call goes, and no other one.
    fn write_next(&self, version: &NewVersion) -> Result<Header, End> {
        let root = &self.roots.state.path;
        let id = version.zone.id();
        let own = (version.encoded.version(), &version.made);
        let header = match prepare(root, id, &version.encoded, &version.made) {
            Ok(header) => header,
            Err(error) => {
                if !matches!(error, PrepareError::NextStands(_)) {
                    self.discard_prepared(id, own);
                }
                return refused(NotRenewed::File(error.to_string()));
            }
        };
        if let Err(error) = self.generations.sync_pointer() {
            self.discard_prepared(id, own);
            return Err(error.into());
        }
        Ok(header)
    }

    /// Move the row of the zone to `version`, inside one look at the clock. Where nothing was
    /// written, the file of this call goes. Where the end of the write is not known, the zone owes it.
    fn commit(
        &self,
        version: &NewVersion,
        serve: SignedServe,
        work: RowWork,
        (clock, newest_inception, at): (&SharedClock, Option<std::time::SystemTime>, SigningTime),
    ) -> Result<(), End> {
        let id = version.zone.id();
        let active = serve.judged_in.map(Revision::new);
        let now = UnixSeconds::new(self.wall_now());
        // It stands before the write, so no way out of the write loses it.
        self.owe(id, Some(Open::Row(Arc::new(work))));
        let mut wrote = false;
        let done = self.signing_time(clock, newest_inception, &[at], |last| {
            if !version.times.hold_at(last.wall()) {
                return refused(NotRenewed::NotMade(NotMade::Times));
            }
            let serves = std::slice::from_ref(&serve);
            match self.on_store(active, |store, basis| {
                store.serve_signed(serves, basis, now)
            }) {
                Ok(_) => Ok(()),
                Err(error) if is_refusal(&error) => refused(NotRenewed::Store(error)),
                Err(error) => {
                    wrote = true;
                    Err(error.into())
                }
            }
        });
        if done.is_err() && !wrote {
            self.owe(id, None);
            self.discard_prepared(id, (version.encoded.version(), &version.made));
        }
        done
    }

    /// Delete the prepared version of the zone `id` where it is the one of this call. A file that
    /// stays blocks nothing: no row names it, so the next renewal or the next start deletes it.
    fn discard_prepared(&self, id: &ZoneId, (version, made): (VersionId, &Made)) {
        let root = &self.roots.state.path;
        let gone = read_header(root, id, Which::Next).and_then(|header| {
            let is_own = |header: &Header| header.version() == version && header.made() == made;
            match header.as_ref().is_none_or(is_own) {
                true => discard_next(root, id)
                    .map(|_| ())
                    .map_err(SignedUnread::from),
                false => Ok(()),
            }
        });
        if let Err(error) = gone {
            tracing::warn!(
                zone = id.as_str(),
                error = error.to_string(),
                "the prepared version of a renewal that ended waits for its cleanup"
            );
        }
    }

    /// Give `version`, whose row names it, the name of the committed one, and publish `set`, which
    /// holds it. The version serves also where the rename waits.
    fn put_in_force(&self, live: &Live, set: Zones, version: &Arc<Zone>) {
        let id = version.id();
        let header = match self.unsettled().of(id) {
            Some(Open::Row(work)) => Some(Arc::new(work.header.clone())),
            Some(Open::Rename(header)) => Some(header),
            None => None,
        };
        let open = header.filter(|header| !self.rename_next(version, header));
        self.owe(id, open.map(Open::Rename));
        let (zones, emptied) = self.listed(set, PublishedAs::Generation);
        live.publish_zones(Arc::new(zones), |zones| {
            if let Some(commit) = &self.zones_commit {
                commit.commit_zones(zones);
            }
        });
        emptied.log(*self);
        self.end_what_serves(live);
    }

    /// Whether the version of `header` has the name of the committed one now.
    fn rename_next(&self, zone: &Zone, header: &Header) -> bool {
        match settle(&self.roots.state.path, zone.id(), zone.apex(), header) {
            Ok(_) => true,
            Err(error) => {
                tracing::warn!(
                    zone = zone.id().as_str(),
                    error = error.to_string(),
                    "a signed version serves, and its file waits for its name"
                );
                false
            }
        }
    }

    /// End what the zone `id` owes from an earlier call.
    fn settle_open(&self, id: &ZoneId) -> Result<(), End> {
        let Some(live) = &self.live else {
            return Ok(());
        };
        match self.unsettled().of(id) {
            None => Ok(()),
            Some(Open::Rename(header)) => {
                let published = live.snapshot();
                let ended = match served_zone(&published, id) {
                    Some(zone) => self.rename_next(zone, &header),
                    None => true,
                };
                match ended {
                    true => {
                        self.owe(id, None);
                        Ok(())
                    }
                    false => waits("the file of the version that serves waits for its name"),
                }
            }
            Some(Open::Row(work)) => self.settle_row(live, id, &work),
        }
    }

    /// End the write of a row whose end was not known. Its proof says which version the zone has:
    /// the new one is published, and with the one of before the new one goes, because nothing named
    /// it. The next renewal then makes another one.
    fn settle_row(&self, live: &Live, id: &ZoneId, work: &RowWork) -> Result<(), End> {
        let active = self.generations.current()?;
        let row = self.proven_row(work.version.apex(), active)?;
        if names(row.as_ref(), &work.header) {
            let published = live.snapshot();
            let version = self.version_on(&published, id, work)?;
            // Its own room is the one that it takes now.
            self.leave_room_but(Some(id));
            let set = self.set_of(&published, &version);
            self.leave_room_but(None);
            let set = set.map_err(End::Waits)?;
            self.put_in_force(live, set, &version);
            tracing::info!(
                zone = id.as_str(),
                "a signed version whose row was not known serves now"
            );
            return Ok(());
        }
        self.owe(id, None);
        if same_row(row.as_ref(), work.base.as_ref()) {
            self.discard_prepared(id, (work.header.version(), work.header.made()));
            return Ok(());
        }
        let shown = |row: Option<&WitnessRow>| {
            row.map_or_else(|| String::from("none"), |row| row.serial.to_string())
        };
        let reason = format!(
            "{}: its row in the serial witness has the serial {}, and this server wrote {} over {}. \
             Make sure that no other program writes the state root, then restart the server",
            super::start::STOP_FILES,
            shown(row.as_ref()),
            work.header.version().serial,
            shown(work.base.as_ref()),
        );
        self.stop_zone(id, &reason);
        refused(NotRenewed::Stopped(Arc::from(reason)))
    }

    /// The version of `work` on the source that serves now. A generation can have built the zone
    /// again, and then the version comes from its file.
    fn version_on(
        &self,
        published: &Snapshot,
        id: &ZoneId,
        work: &RowWork,
    ) -> Result<Arc<Zone>, End> {
        let Some(now) = shared(published, id) else {
            return waits("no zone of this id serves, and its row names a new version");
        };
        if Arc::ptr_eq(now, &work.source) {
            return Ok(Arc::clone(&work.version));
        }
        for which in [Which::Next, Which::Committed] {
            let file = read(&self.roots.state.path, id, now.apex(), which)?;
            if let Some(file) = file.filter(|file| *file.header() == work.header) {
                let zone = file.onto(Zone::clone(now));
                return zone
                    .map(Arc::new)
                    .map_err(|error| End::Waits(error.to_string()));
            }
        }
        waits("the file of the version that the row names is not there")
    }
}

/// The zone `id` of an operator in the set of `published`.
fn shared<'s>(published: &'s Snapshot, id: &ZoneId) -> Option<&'s Arc<Zone>> {
    let zone = served_zone(published, id)?;
    published.zones.at_apex(zone.apex())
}

fn not_made(why: NotMade) -> End {
    End::Refused(NotRenewed::NotMade(why))
}

/// Whether two reads gave the same row, but for its time.
fn same_row(one: Option<&WitnessRow>, other: Option<&WitnessRow>) -> bool {
    let value = |row: &WitnessRow| (row.serial, row.digest, row.digest_version);
    one.map(value) == other.map(value)
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
mod tests;
