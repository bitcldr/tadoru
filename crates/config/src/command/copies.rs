//! The load of the copy of a secondary zone under the lock of the applier.
//!
//! The task of a secondary writes the temporary file of a new copy first, outside the lock
//! ([`zone_store::secondary_copies::stage`]), because a copy of many records takes time to sync.
//! Then [`ZonesHandle::load_copy`] takes the lock and goes through these steps in order:
//!
//! 1. The zone is still the one that asked: the lock came before the deadline of the try, and the
//!    revision in force holds a secondary at the id, at the apex of the copy, whose primaries name
//!    the primary that gave it, and whose `zonemd` is the value that the verification of the copy
//!    used.
//! 2. The serial witness judges the copy against the row of its apex. A copy is refused rather
//!    than moved: its serial is its primary's.
//! 3. The set of zones with the copy, built and checked with every rule of a set and of the files,
//!    with its lists of differences. So the publish of step 7 cannot fail for a rule.
//! 4. The rename of `secondary.zone` into place, and the sync of its directory.
//! 5. `secondary.checked` for the serial of the copy.
//! 6. The row of the witness, with its sync.
//! 7. The publish of the set of step 3, and the copy in memory becomes the new copy.
//!
//! Where the zone in force serves the serial and the digest of the copy already, nothing new
//! serves: step 2 writes the row where it moves, puts the copy in place as step 4 does, so the
//! file holds the mark of the ZONEMD verification of this copy, and writes `secondary.checked`.
//! Nothing is published, and the try is a check that worked. A rename that fails still writes the
//! check, as the file that stands holds the same serial and digest, and the load fails. A crash
//! between the deletion of the check, which comes before the rename, and the write of the new
//! check leaves the copy with no check: the next start takes the deadline of its load, which is no
//! later, and a try comes sooner. That window is the cost of the mark of such a copy.
//!
//! A refusal at steps 1 to 3 writes nothing, and the temporary file goes. A failure at steps 4 to 6
//! ends the load there, and the zone serves the copy before it, which its row covers. The copy
//! comes before its row: a crash after the rename leaves a copy ahead of its row that nothing
//! served, and the next start judges it ahead. No crash leaves a row ahead of the copy that a
//! secondary, which never moves its serial, could not pass. A load writes no row of the ledger: a
//! transfer is state of the node, and no command of the configuration.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tadoru_core::UnixSeconds;

use dns_proto::transfer::Difference;
use dns_proto::{Name, Serial};
use zone::copy::{Copy, CopyDeadline, CopyOver, CopyStamp, CopyTimers, StoredOver};
use zone::{ContentDigest, Origin, ZoneId, ZoneWarning};
use zone_store::secondary_copies::{Checked, PlaceError, Staged};

use crate::command::applying::Purpose;
use crate::command::journal::updates::Writing;
use crate::command::journal::updates::held_set::SetRefused;
use crate::command::witness::copies::CopyJudged;
use crate::command::witness::lists::PublishedAs;
use crate::command::{CommandId, ConfigManager, Locked, Shut, ZonesHandle};
use crate::generation::ConfigGeneration;
use settings::error::ConfigError;
use settings::live::Snapshot;
use settings::local_root_state::{RootUse, StartCheck};
use settings::zones::ZonemdPolicy;

mod asked;
mod check;
#[cfg(test)]
pub(in crate::command) mod hooks;
/// A build that is no test of this crate has the fallbacks of the hooks of a load, a check and a
/// start, which give what they do alone: no step fails, no load stops after a step, nothing runs
/// before the lock, no digest is counted, a read of a copy goes on, the workers are the
/// parallelism of the system, and each refusal of a set names its copy.
#[cfg(not(test))]
mod hooks {
    use std::path::Path;

    use super::LoadRefused;
    use crate::command::ConfigManager;

    /// The steps of a load that writes, as the real module names them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Step {
        Source,
        Check,
        Row,
    }

    #[inline(always)]
    pub(super) fn fail_at(_: Step) -> Result<(), zone_store::secondary_copies::PlaceError> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn row_fails_at(_: Step) -> Result<(), LoadRefused> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn crashes_after(_: Step) -> bool {
        false
    }

    #[inline(always)]
    pub(super) fn before_lock(_: &ConfigManager) {}

    #[inline(always)]
    pub(super) fn digest_under_lock() {}

    #[inline(always)]
    pub(super) fn workers() -> Option<usize> {
        None
    }

    #[inline(always)]
    pub(super) fn at_read(_: &Path) {}

    #[inline(always)]
    pub(super) fn at_verified(_: &Path) {}

    #[inline(always)]
    pub(super) fn names_nothing() -> bool {
        false
    }
}
pub(in crate::command) mod kept;
mod removal;
pub mod root;
pub(in crate::command) mod start;

pub use asked::{AskHolds, CheckAsk, CopyAsk, ParentWord, SecondaryBook};
pub use check::{CheckDone, CheckRefused, CopyExpired};
pub use removal::CopyFiles;

/// The reason of the stop of a secondary zone whose copy passed its deadline: it answers no name
/// until a check of its primaries works or a new copy loads. The copy stays on the disk and in
/// memory.
pub const STOP_EXPIRED: &str = "expired";

/// The reason of the stop of a secondary zone whose copy on the disk the serial witness refuses at
/// a start: a served serial with other records, or a serial behind the row. No move of the serial
/// is queued, because the serial of a copy is its primary's. The zone answers no name until a copy
/// that the witness takes loads. The copy stays on the disk and in memory.
pub const STOP_WITNESS_BEHIND: &str = "witness-behind";

/// The first word of the reason of the stop of a secondary zone whose settings did not read at a
/// start, so its copy cannot be judged with the clamps of its revision. A check that works, which
/// reads them again, or a new copy serves again.
pub const STOP_SETTINGS_UNREAD: &str = "settings-unread";

/// A copy that the task of a secondary loads ([`ZonesHandle::load_copy`]).
#[derive(Debug)]
pub struct CopyLoad {
    pub id: ZoneId,
    /// The copy, built by the rules of a copy from a whole transfer, or from the copy in memory
    /// and the differences of an incremental one.
    pub copy: Copy,
    /// The text of the copy, written to its temporary file and synced.
    pub staged: Staged,
    /// The primary that gave the copy.
    pub from: SocketAddr,
    /// When the transfer ended.
    pub transferred: SystemTime,
    /// The deadline that the load sets, which the header of the staged text holds too.
    pub expires: SystemTime,
    pub transfer: CopyTransfer,
    /// The deadline of the try. A load that takes the lock after it is [`LoadRefused::Late`].
    pub deadline: Instant,
    /// The value of `zonemd` that the ZONEMD verification of the copy used, whose mark the staged
    /// text holds. A revision in force with another value is [`LoadRefused::Changed`].
    pub zonemd: ZonemdPolicy,
}

/// How the copy came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyTransfer {
    /// A whole transfer: the publish takes the difference over every owner.
    Whole,
    /// An incremental transfer whose differences hold records at `owners`: the publish takes the
    /// difference at those owners, as a journal command does.
    Incremental { owners: Vec<Name<'static>> },
}

impl CopyTransfer {
    /// The incremental transfer of `differences`, with the owner of each of their records, once.
    pub fn incremental<'d>(differences: impl IntoIterator<Item = &'d Difference>) -> Self {
        let mut owners: Vec<Name<'static>> = differences
            .into_iter()
            .flat_map(Difference::records)
            .map(|record| record.name.clone())
            .collect();
        // In the order of the lowercased wire form, so each owner is once whatever its case.
        owners.sort_by_cached_key(|owner| owner.wire().to_ascii_lowercase());
        owners.dedup_by(|one, other| one.wire().eq_ignore_ascii_case(other.wire()));
        Self::Incremental { owners }
    }
}

/// What a load did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyLoaded {
    /// The copy serves at `serial`, with the warnings of its build and of the set, the first
    /// [`Copy::MAX_WARNINGS`] of each.
    Served {
        serial: Serial,
        warnings: Vec<ZoneWarning>,
    },
    /// The zone already serves the serial and the digest of the copy, so nothing new serves: the
    /// try is a check that worked, `secondary.checked` holds it, and `secondary.zone` holds the
    /// copy with the mark of its verification.
    Current { serial: Serial },
}

/// Why a primary that a revision no longer names, or a zone that is gone, takes no copy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CopyGone {
    /// The revision in force holds no secondary zone at the id.
    #[error("the revision in force holds no secondary zone {0}")]
    Zone(ZoneId),
    /// The secondary of the revision answers for another name than the copy.
    #[error("secondary zone {id} answers for {apex} now, and the copy is of {copy}")]
    Apex {
        id: ZoneId,
        apex: Name<'static>,
        copy: Name<'static>,
    },
    /// The primaries of the revision no longer name the primary that gave the copy.
    #[error("the primaries of secondary zone {id} no longer name {from}, which gave the copy")]
    Primary { id: ZoneId, from: SocketAddr },
    /// The revision in force holds no local root at the id.
    #[error("the revision in force holds no local root {0}")]
    LocalRoot(ZoneId),
    /// The local root of the revision is idle: the walk cannot use a copy now.
    #[error("local root {id} takes no copy now: {usage}")]
    Idle { id: ZoneId, usage: RootUse },
}

/// A key of `primary_key` in the words of a refusal: its name without the last dot, or "none".
fn shown(key: Option<&Name<'static>>) -> String {
    key.map_or_else(|| String::from("none"), settings::transfer::shown_key)
}

/// Why a copy did not load. A refusal at steps 1 to 3 writes nothing. A failure at steps 4 to 6
/// ends the load there, and the zone serves the copy before it.
#[derive(Debug, thiserror::Error)]
pub enum LoadRefused {
    /// The applier is closed for a stop of the server.
    #[error("the server is stopping, so the copy does not load")]
    Stopping,
    /// The change `command` of signed zones is not at its end. The load wrote nothing, and a later
    /// try takes the copy.
    #[error(
        "the change {command} of signed zones has not settled, so the copy changes nothing now"
    )]
    NotSettled { command: CommandId },
    /// The load took the lock of the applier after the deadline of its try.
    #[error("the load waited for the lock past the deadline of its try, so the copy does not load")]
    Late,
    /// The zone of the try left the refresh task and came back as another zone at the same id
    /// while the copy came.
    #[error("the zone left and came back while the copy came, so the copy does not load")]
    Left,
    /// The zone of the try is turned off in the revision in force: it takes no copy and no check
    /// until it is on again.
    #[error("the zone is turned off, so the copy does not load")]
    Off,
    /// A revision took the zone away, or changed it, while the copy came.
    #[error("{0}, so the copy does not load")]
    Gone(CopyGone),
    /// A revision changed `zonemd` of the zone after the verification of the copy, or after the
    /// start of the try of a check: the copy was judged by a value that is no longer in force.
    /// That revision asks for a try of its own.
    #[error(
        "a revision changed zonemd from {verified} to {in_force} after the copy was verified, so \
         the copy does not load",
        verified = verified.as_str(),
        in_force = in_force.as_str()
    )]
    Changed {
        verified: ZonemdPolicy,
        in_force: ZonemdPolicy,
    },
    /// A revision changed `primary_key` of the zone after the start of the try, also to another
    /// key and back, or turned the zone off or on with a key. The try signed with `tried`, and
    /// the key in force is `in_force`. The task starts a new try at once.
    #[error(
        "a revision changed primary_key, or turned the zone off or on, after the try started, so \
         the try changes nothing: no copy loads and no deadline moves (the try signed with {}, and \
         the key in force is {})",
        shown(.tried.as_ref()),
        shown(.in_force.as_ref())
    )]
    KeyChanged {
        tried: Option<Name<'static>>,
        in_force: Option<Name<'static>>,
    },
    /// A revision changed how the zone asks its primaries after the start of the try: plain to
    /// TLS or QUIC, other entries, pins or client certificate, also a change and back. The task
    /// starts a new try at once.
    #[error(
        "a revision changed the transport of the primaries of the zone after the try started, so \
         the try changes nothing: no copy loads and no deadline moves"
    )]
    ChannelChanged,
    /// A revision made the zone a secondary catalog zone, or made a catalog zone an ordinary
    /// secondary, after the start of the try. The two take other copies.
    #[error(
        "a revision changed the kind of the zone after the try started, so the try changes \
         nothing: no copy loads and no deadline moves"
    )]
    Role,
    /// A copy with the records of a signer for a secondary catalog zone, or a check or a load of
    /// differences on such a copy, which the zone held before it became a catalog zone. Only a whole
    /// transfer with no signature replaces it.
    #[error(
        "a catalog zone takes no signed copy, so no copy loads and no deadline moves. Turn signing \
         off for the catalog zone at its producer"
    )]
    SignedCatalog,
    /// A check, or a load of differences, of a copy that the key in force did not sign: the copy
    /// came unsigned or under another key, or no copy stands. Only a whole transfer signed under
    /// the key replaces such a copy, so the check moves no deadline and the differences do not
    /// load.
    #[error(
        "no whole transfer signed under primary_key has proved the copy yet, so the check moves no \
         deadline and no differences load"
    )]
    Unproven,
    /// A check, or a load of differences, of a copy of a secondary catalog zone over TLS or QUIC
    /// that no whole transfer under the channel in force proved in this run. Only a whole transfer
    /// over that channel proves it, so the check moves no deadline and the differences do not load.
    #[error(
        "no whole transfer over TLS or QUIC under the channel in force proved the copy of this \
         catalog zone yet, so the check moves no deadline and no differences load"
    )]
    Unencrypted,
    /// The word of the parent of the zone ended before the lock, or the configuration in force asks
    /// the parent another way.
    #[error(
        "what the parent of the zone proved about its DS set no longer stands, so the copy does \
         not load"
    )]
    ParentMoved,
    /// A copy that needs the word of its parent came with none: a check of such a copy that ran
    /// out, or that no transfer proved under the `zonemd` in force in this run. Only a whole
    /// transfer that asks the parent replaces it, so the check moves no deadline.
    #[error(
        "the copy needs what the parent of the zone proves about its DS set, so the check moves no \
         deadline"
    )]
    ParentUnasked,
    /// The serial of the row, with other records. The primary changed its zone and kept its
    /// serial.
    #[error(
        "the copy holds serial {serial}, which this server served with other records. The \
         primary changed its zone and kept its serial: it must move its serial ahead"
    )]
    SameSerial { serial: Serial },
    /// A serial behind the row, or 2^31 from it.
    #[error(
        "the copy holds serial {serial}, behind the serial {witness} that this server served. \
         The primary went back: it must move its serial past {witness}, or the serial witness \
         is reset"
    )]
    Behind { serial: Serial, witness: Serial },
    /// A stop of the serial witness at the apex, which the reason names with its way out.
    #[error("{reason}")]
    Witness { reason: String },
    /// The set of zones with the copy breaks a rule of a set.
    #[error("the set of zones with the copy is refused: {0}")]
    Set(zone::ZoneError),
    /// The set of zones with the copy breaks a rule across the files of the configuration.
    #[error("the set of zones with the copy is refused: {0}")]
    Files(ConfigError),
    /// The revision in force does not read.
    #[error("the revision in force does not read: {0}")]
    Revision(crate::command::CommandError),
    /// A held zone, whose journal the set reads as the next generation does, did not read.
    #[error("a held zone did not read, so the copy does not load: {0}")]
    Held(crate::command::UpdateFailed),
    /// Step 4: the rename of the copy into place, or the sync of its directory.
    #[error("the copy could not be put in place: {0}")]
    Source(PlaceError),
    /// Step 5: the write of `secondary.checked`.
    #[error("the check of the copy could not be written: {0}")]
    Check(PlaceError),
    /// Step 6: the write of the row of the serial witness.
    #[error("the serial witness could not be written: {0}")]
    Row(state::StoreError),
}

/// The copy of a secondary that the applier holds, with the deadline that it serves to, which the
/// task of the zone shares, its stamp, which names the primary that gave it, and what the start
/// found of it.
#[derive(Debug, Clone)]
pub struct HeldCopy {
    copy: Arc<Copy>,
    /// The digest of the zone of the copy, which its load computed.
    digest: ContentDigest,
    /// The cell of the deadline of this copy, the very cell that its zone answers by
    /// ([`zone::Zone::copy_deadline`]). Each copy has its own: a load of a new copy never moves
    /// the cell of the copy before, which a query that holds the zone before still reads.
    deadline: CopyDeadline,
    /// The stamp of this copy, the very stamp that its zone carries ([`zone::Zone::copy_stamp`]):
    /// the primary that gave it, its transfer, and the cell of its last check. It is the only
    /// place that names the primary of the copy.
    stamp: CopyStamp,
    /// What the start found of the copy that it read from the disk, and `None` for a copy that a
    /// load put in place.
    start: Option<StartCheck>,
    /// The TSIG key that signed the transfer of the copy, as the header of its file names it, or
    /// `None` for a copy that came unsigned. Boxed, so a copy of no key stays small.
    key: Option<Box<Name<'static>>>,
    /// The channel turn of the zone at the whole transfer over TLS or QUIC in this run of the
    /// server that proved the copy, or that a load of differences on such a copy kept. `None` for
    /// a copy that came over TCP, for a copy that the start read from the disk, and for a load with
    /// no try. Only memory holds it, so each start proves each copy again.
    proof: Option<u64>,
    /// The value of `zonemd` under which the copy took the word of its parent in this run of the
    /// server, or that a load found it current with. `None` for a copy that needed no such word,
    /// and for one that the start read from the disk.
    parent: Option<ZonemdPolicy>,
}

/// Whether `held` is a copy whose primary signs the zone.
fn holds_signed(held: Option<&HeldCopy>) -> bool {
    held.is_some_and(|held| held.copy.zone().is_signed_copy())
}

impl HeldCopy {
    pub fn copy(&self) -> &Arc<Copy> {
        &self.copy
    }

    /// The digest of the zone of the copy.
    pub fn digest(&self) -> ContentDigest {
        self.digest
    }

    pub fn deadline(&self) -> &CopyDeadline {
        &self.deadline
    }

    /// The primary that gave the copy, as its stamp names it.
    pub fn from(&self) -> SocketAddr {
        self.stamp.from()
    }

    /// The stamp of the copy, which its zone carries too.
    pub fn stamp(&self) -> &CopyStamp {
        &self.stamp
    }

    /// What the start found of the copy, where the start read it from the disk.
    pub fn start(&self) -> Option<&StartCheck> {
        self.start.as_ref()
    }

    /// The TSIG key that signed the transfer of the copy, or `None` for a copy that came unsigned.
    pub fn key(&self) -> Option<&Name<'static>> {
        self.key.as_deref()
    }

    /// The channel turn of the whole transfer over TLS or QUIC in this run that proved the copy,
    /// where one did.
    pub fn proof(&self) -> Option<u64> {
        self.proof
    }

    /// Whether a check cannot extend the copy under `zonemd`, because only a transfer
    /// that asks its parent again proves it: the copy needs the word of its parent, and it did not
    /// take that word under this value in this run, or it `ran_out` since then.
    fn waits_for_parent(&self, zonemd: ZonemdPolicy, ran_out: bool) -> bool {
        zonemd.asks_parent(self.copy.zone().signed().is_some())
            && (self.parent != Some(zonemd) || ran_out)
    }

    /// This copy of the book with `copy` in its place, the same copy with other values of
    /// `zone.toml`: the digest, the deadline and the stamp stay.
    pub(in crate::command) fn with_copy(self, copy: Arc<Copy>) -> Self {
        Self { copy, ..self }
    }
}

/// What a load or a check of the refresh task committed, `done`, with the copy that the book holds
/// after it, `held`, as the commit put it there under the same hold of the lock. So the caller
/// knows the cell of the deadline that the zone answers by, with no second read of the book.
/// Only the commit builds one.
#[derive(Debug, Clone)]
pub struct Committed<T, H = HeldCopy> {
    done: T,
    held: H,
}

impl<T, H> Committed<T, H> {
    /// What the commit did, with the copy that it put in the book.
    pub(in crate::command) fn new(done: T, held: H) -> Self {
        Self { done, held }
    }

    /// What the commit did.
    pub fn done(&self) -> &T {
        &self.done
    }

    /// The copy that the book holds after the commit.
    pub fn held(&self) -> &H {
        &self.held
    }

    /// What the commit did, and the copy that the book holds after it.
    pub fn into_parts(self) -> (T, H) {
        (self.done, self.held)
    }
}

/// How a load ended inside the lock.
pub(in crate::command) enum Ended {
    Refused(LoadRefused),
    /// A test stopped the load after a step, as a crash there does. A build without the hooks of
    /// the tests never ends a load so.
    Crashed,
}

impl From<Shut> for LoadRefused {
    fn from(shut: Shut) -> Self {
        match shut {
            Shut::Stopping => Self::Stopping,
            Shut::NotSettled { command } => Self::NotSettled { command },
        }
    }
}

impl From<LoadRefused> for Ended {
    fn from(refused: LoadRefused) -> Self {
        Self::Refused(refused)
    }
}

impl ZonesHandle<'_> {
    /// Load `load`, the new copy of a secondary zone, at `now`, in the order of the module
    /// documentation, under the lock of the applier. It waits for the lock, so the try that asked
    /// waits for the load to its end.
    ///
    /// # Errors
    ///
    /// The step that refused or failed. Each leaves the zone serving the copy before the load.
    pub fn load_copy(self, load: CopyLoad, now: UnixSeconds) -> Result<CopyLoaded, LoadRefused> {
        match self.manager.load_copy_ended(load, now.value()) {
            Ok(loaded) => Ok(loaded),
            Err(Ended::Refused(refused)) => Err(refused),
            Err(Ended::Crashed) => Err(LoadRefused::Stopping),
        }
    }

    /// The copy of zone `id` that the applier holds, with its deadline, or `None` where it holds
    /// none or the applier is closed.
    pub fn held_copy(self, id: &ZoneId) -> Option<HeldCopy> {
        let applying = self.manager.hold_for(Purpose::Read).ok()?;
        applying.locked().held_copy(id)
    }

    /// The copy of zone `id` that the applier holds, as [`ZonesHandle::held_copy`], and what it
    /// lacks of its proof: the `primary_key` in force did not sign it ([`unproven`]), or it is the
    /// copy of a secondary catalog zone over TLS or QUIC that no whole transfer under the channel
    /// in force proved in this run ([`unencrypted`]). Each try of such a zone is a whole
    /// transfer. Read in one hold of the lock, against the revision in force.
    pub fn held_copy_proof(self, id: &ZoneId) -> (Option<HeldCopy>, Proof) {
        let Ok(applying) = self.manager.hold_for(Purpose::Read) else {
            return (None, Proof::default());
        };
        let locked = applying.locked();
        let held = locked.held_copy(id);
        let Some(snapshot) = self.manager.live.as_ref().map(|live| live.snapshot()) else {
            return (held, Proof::default());
        };
        let key = served_zone(&snapshot, id)
            .and_then(|zone| zone.overrides().notifiers())
            .and_then(zone::Notifiers::key)
            .cloned();
        let key = unproven(key.as_ref(), held.as_ref());
        let turn = locked.zone_book().channel_turn_of(&snapshot, id).0;
        let channel = unencrypted(&snapshot, id, turn, held.as_ref());
        (
            held,
            Proof {
                whole: key || channel,
                rekey: key,
            },
        )
    }

    /// The octets that the copies in memory hold ([`Copy::footprint`]): each the zone that it
    /// serves and the records as its primary sent them, and the copy of the local root
    /// ([`zone::copy::RootRecords::footprint`]).
    pub fn copies_footprint(self) -> usize {
        match self.manager.hold_for(Purpose::Read) {
            Ok(applying) => {
                let book = applying.locked().zone_book();
                book.copies_footprint()
                    .saturating_add(book.root().footprint())
            }
            Err(_) => 0,
        }
    }
}

impl ConfigManager {
    /// The steps of [`ZonesHandle::load_copy`], with the crash of a test.
    pub(in crate::command) fn load_copy_ended(
        &self,
        load: CopyLoad,
        now: i64,
    ) -> Result<CopyLoaded, Ended> {
        self.load_copy_ended_with(load, None, now)
            .map(|committed| committed.into_parts().0)
    }

    /// The steps of a load, with what the refresh task asks under the lock where `ask` is some
    /// ([`ZonesHandle::load_copy_asked`]), and the copy that the book holds after it.
    pub(in crate::command) fn load_copy_ended_with(
        &self,
        mut load: CopyLoad,
        ask: Option<&CopyAsk>,
        now: i64,
    ) -> Result<Committed<CopyLoaded>, Ended> {
        let id = &load.id;
        // Before the lock, the digest of the zone of the copy, which costs a pass over the copy. No
        // value of `zone.toml` is part of it, so the values that the copy takes under the lock,
        // from the revision in force then, leave it as it is.
        let early = self.live.as_ref().map(|live| live.snapshot());
        let digest = load.copy.zone().digest();
        let serial = load.copy.zone().soa().serial;
        let early_serving = early
            .as_deref()
            .and_then(|early| answering_at(early, id, serial))
            .map(zone::Zone::digest);
        hooks::before_lock(self);
        let applying = self.hold_for(Purpose::Write).map_err(LoadRefused::from)?;
        let locked = applying.locked();
        // Step 1: the zone is still the one that asked.
        if Instant::now() >= load.deadline {
            return Err(LoadRefused::Late.into());
        }
        if let Some(ask) = ask {
            ask.refusal()?;
        }
        let Some(live) = &self.live else {
            return Err(LoadRefused::Gone(CopyGone::Zone(id.clone())).into());
        };
        let published = live.snapshot();
        if let Some(ask) = ask {
            ask.generation_refusal(&locked, &published, id)?;
        }
        let secondary = locked.asks(&published, id, load.copy.zone().apex(), load.from)?;
        if secondary.zonemd() != load.zonemd {
            return Err(LoadRefused::Changed {
                verified: load.zonemd,
                in_force: secondary.zonemd(),
            }
            .into());
        }
        if let Some(ask) = ask {
            ask.role_refusal(&secondary)?;
        }
        let held_before = locked.held_copy(id);
        // The differences of a signed copy rest on it, also where their end has no signature.
        let mut signed = load.copy.zone().is_signed_copy();
        if load.transfer != CopyTransfer::Whole {
            signed |= holds_signed(held_before.as_ref());
        }
        if secondary.is_catalog() && signed {
            return Err(LoadRefused::SignedCatalog.into());
        }
        if let Some(ask) = ask {
            ask.key_refusal(&secondary, locked.zone_book().key_turn_of(&published, id))?;
            ask.channel_refusal(locked.zone_book().channel_turn_of(&published, id).0)?;
            let signed = load.copy.zone().signed().is_some();
            ask.parent_refusal(load.zonemd.asks_parent(signed))?;
        }
        // A copy that the key in force did not sign takes only a whole transfer under the key, and
        // the first one that loads may move the serial witness back once: the copy before came
        // unsigned or under another key, so its history proves nothing.
        let unproven = ask.is_some() && unproven(secondary.primary_key(), held_before.as_ref());
        if unproven && load.transfer != CopyTransfer::Whole {
            return Err(LoadRefused::Unproven.into());
        }
        // A copy of a secondary catalog zone over TLS or QUIC that no whole transfer under the
        // channel in force proved takes only a whole transfer too. It moves no serial witness back:
        // a channel is no key, and the witness keeps the history of the zone.
        let turn = locked.zone_book().channel_turn_of(&published, id).0;
        if ask.is_some()
            && unencrypted(&published, id, turn, held_before.as_ref())
            && load.transfer != CopyTransfer::Whole
        {
            return Err(LoadRefused::Unencrypted.into());
        }
        let proof = proof_of_load(&published, &load, ask, held_before.as_ref());
        let rekey = unproven;
        // The deadline of the copy from the bounds in force now, and the header of the staged copy
        // with it, before anything is written.
        if let Some(ask) = ask {
            let timers = CopyTimers::of(load.copy.zone().soa(), secondary.bounds());
            load.expires = timers.after_load(load.transferred, ask.expire);
            load.staged
                .set_expires(load.expires)
                .map_err(LoadRefused::Source)?;
        }
        // The values of the revision in force, which a revision that landed since the read above
        // changed, a cell of its own for the deadline of the new copy, which its zone answers by,
        // and a stamp of its own. The copy of a transfer holds its zone alone, so the zone takes
        // them in place. The cells of the copy before stay as they are, so a query that still
        // holds that zone reads its own deadline, and a load that fails below moves nothing.
        // The transport that the header of the staged copy names, so the stamp and the file on
        // the disk name one transport.
        let over = StoredOver::Known(load.staged.over());
        let stamp = CopyStamp::new(load.from, over, load.transferred, load.transferred);
        let ended = Kept::of(&load, ask, proof);
        let copy = Arc::new(
            with_served_values(&published, id, load.copy)
                .with_deadline(&CopyDeadline::new(load.expires))
                .with_stamp(&stamp),
        );
        let zone = copy.zone();
        // Whether the load takes out a mark of a rekey: a copy that the key in force did not sign,
        // or a mark that stands of a rekey that failed before its row, also where the key in force
        // went back to the key that signed the copy before.
        let clears = unproven || locked.rekey_pending_at(zone.apex());
        // Step 2: the serial witness judges the copy. The row covers the expire of the copy after
        // the clamps, and the deadline that the load sets too.
        let expire = expire_of(&secondary, zone).max(seconds_until(load.transferred, load.expires));
        let judged = match rekey {
            true => locked.judge_rekeyed_copy(zone, digest, expire, now)?,
            false => locked.judge_copy(zone, digest, expire, now)?,
        };
        let serving = serving_under_lock(&published, early.as_deref(), early_serving, id, serial);
        let row = match judged {
            CopyJudged::Same { expire } if serving == Some(digest) => {
                // The row first, as a load writes it after a copy of this serial, which the file
                // on the disk holds already. Then the copy with the mark of its verification,
                // which that file of an older load does not hold. The install deletes the check
                // before its rename, so the check comes last, and also where the install failed:
                // the file that stands then holds the same serial and digest.
                if let Some(row) = &expire {
                    locked.write_copy_row(id, row).map_err(LoadRefused::Row)?;
                }
                let installed =
                    hooks::fail_at(hooks::Step::Source).and_then(|()| load.staged.install());
                let check = Checked::new(serial, load.transferred, load.expires, load.from);
                // Through the directory that the stage held where the install worked.
                let checked = match &installed {
                    Ok(installed) => installed.write_checked(&check),
                    Err(_) => zone_store::secondary_copies::write_checked(
                        &self.roots.state.path,
                        id,
                        &check,
                    ),
                };
                installed.map_err(LoadRefused::Source)?;
                checked.map_err(LoadRefused::Check)?;
                // The copy that the key proved is in place, with no row to carry the end of the
                // mark of a rekey, so it goes in a batch of its own.
                if clears {
                    locked
                        .clear_rekey_pending(id, zone.apex())
                        .map_err(LoadRefused::Row)?;
                }
                // The copy that serves stays, with its primary and its transfer, and the transfer
                // counts as a check that found it current: its last check moves.
                let kept = served_copy(&published, locked.held_copy(id).as_ref(), id);
                let held = locked.keep_copy(id, kept.unwrap_or(copy), digest, ended);
                return Ok(Committed::new(CopyLoaded::Current { serial }, held));
            }
            // The zone in force serves the serial with other records than its row names, and one
            // serial never names two contents.
            CopyJudged::Same { .. } if serving.is_some() => {
                return Err(LoadRefused::SameSerial { serial }.into());
            }
            CopyJudged::Same { expire } => expire,
            // The zone in force serves the serial with other records, which a row that cannot
            // compare digests holds no word of: one serial never names two contents.
            CopyJudged::Row(row)
                if row.adopts() && serving.is_some_and(|served| served != digest) =>
            {
                return Err(LoadRefused::SameSerial { serial }.into());
            }
            CopyJudged::Row(row) => Some(row),
            CopyJudged::Unjudged => None,
        };
        // A rekey leaves the old serials of the row behind, which a secondary of this one can still
        // hold: the publish of the copy and each one after it are in a whole-zone time, so no IXFR
        // answer sends a difference across the change. The write of the row writes the same
        // quarantine row to the store.
        if let Some((apex, old)) = row
            .as_ref()
            .and_then(crate::command::witness::copies::CopyRow::rekeyed)
        {
            let max_expire = row
                .as_ref()
                .and_then(crate::command::witness::copies::CopyRow::max_expire);
            let wait = i64::from(max_expire.unwrap_or(state::UNKNOWN_EXPIRE));
            locked
                .witness_book()
                .widen_whole_zone_time(state::QuarantineRow {
                    apex: apex.to_vec(),
                    until: tadoru_core::UnixSeconds::new(now.saturating_add(wait)),
                    max_expire,
                    command: [0; 16],
                    old,
                });
        }
        // Step 3: the set with the copy, checked with the held zones as the next generation reads
        // them, with its lists.
        let held = self
            .held_replays(&applying, Writing::Load, id)
            .map_err(LoadRefused::Held)?;
        let zones = self
            .set_with_held(&published, held, Arc::clone(copy.shared_zone()))
            .map_err(set_refused)?;
        let mut warnings: Vec<ZoneWarning> = copy.zone().warnings().to_vec();
        warnings.extend(zones.copy_warnings(id));
        let base = served_zone(&published, id);
        let (zones, emptied) = match (&load.transfer, base) {
            (CopyTransfer::Incremental { owners }, Some(base)) => {
                locked.listed(zones, PublishedAs::Copy { id, base, owners })
            }
            _ => locked.listed(zones, PublishedAs::Generation),
        };
        // The mark of a rekey, before its copy is in place: a crash before the batch of its row
        // leaves the mark, and the start then holds that copy with no key.
        if let Some((apex, _)) = row
            .as_ref()
            .and_then(crate::command::witness::copies::CopyRow::rekeyed)
        {
            locked
                .write_rekey_pending(id, apex)
                .map_err(LoadRefused::Row)?;
        }
        // Step 4: the source.
        hooks::fail_at(hooks::Step::Source).map_err(LoadRefused::Source)?;
        let installed = load.staged.install().map_err(LoadRefused::Source)?;
        if hooks::crashes_after(hooks::Step::Source) {
            return Err(Ended::Crashed);
        }
        // Step 5: the check, through the directory that the stage held.
        let check = Checked::new(serial, load.transferred, load.expires, load.from);
        hooks::fail_at(hooks::Step::Check).map_err(LoadRefused::Check)?;
        installed
            .write_checked(&check)
            .map_err(LoadRefused::Check)?;
        if hooks::crashes_after(hooks::Step::Check) {
            return Err(Ended::Crashed);
        }
        // Step 6: the row. A copy that the key in force did not sign yet takes the mark of a rekey
        // of its apex out, with its row or in a batch of its own: the whole transfer under the key
        // proves the copy now in place, whatever the judgment of its row.
        match &row {
            Some(row) => locked
                .write_copy_row_clearing(id, row, clears)
                .map_err(LoadRefused::Row)?,
            None if clears => locked
                .clear_rekey_pending(id, zone.apex())
                .map_err(LoadRefused::Row)?,
            None => {}
        }
        if hooks::crashes_after(hooks::Step::Row) {
            return Err(Ended::Crashed);
        }
        // Step 7: the publish.
        locked.publish_copy_zones(zones);
        let held = locked.keep_copy(id, copy, digest, ended);
        emptied.log(locked);
        tracing::info!(
            zone = %id,
            serial = serial.value(),
            from = %load.from,
            warnings = warnings.len(),
            "a secondary zone loaded a new copy"
        );
        for warning in &warnings {
            tracing::warn!(zone = %id, %warning, "a warning of the copy of a secondary zone");
        }
        Ok(Committed::new(
            CopyLoaded::Served { serial, warnings },
            held,
        ))
    }

    /// The secondary zone `id` of the revision of `published`, with its primaries and the bounds
    /// of its timers, from its `zone.toml`, the `zone.toml` of the secondary catalog zone of a
    /// member, and the `[zones]` of that revision, or `None` where the revision holds no secondary
    /// at the id.
    pub(in crate::command) fn secondary_of(
        &self,
        published: &Snapshot,
        id: &ZoneId,
    ) -> Result<Option<settings::zones::SecondaryZone>, LoadRefused> {
        let record = self
            .recorded_generation(published.revision)
            .map_err(LoadRefused::Revision)?;
        self.secondary_held(published, record.as_ref(), id)
    }

    /// [`ConfigManager::secondary_of`], with `record` the record of the revision of `published`, or
    /// `None` where it has none. Each file is held to `record`.
    fn secondary_held(
        &self,
        published: &Snapshot,
        record: Option<&ConfigGeneration>,
        id: &ZoneId,
    ) -> Result<Option<settings::zones::SecondaryZone>, LoadRefused> {
        let meta = std::path::Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
        let Some(bytes) = self
            .file_in(published.revision, record, &meta)
            .map_err(LoadRefused::Revision)?
        else {
            return Ok(None);
        };
        let text = String::from_utf8_lossy(&bytes);
        // A member takes its primaries, its bounds and its `notify_from` from its secondary
        // catalog zone where it writes none, so the catalog's `zone.toml` of the same revision
        // reads beside it. A revision that holds no such file refuses the member at `member_of`.
        let catalog = toml::from_str::<settings::raw::Zone>(&text)
            .ok()
            .and_then(|raw| raw.member_of)
            .and_then(|of| ZoneId::new(&of).ok())
            .filter(|of| of != id);
        let part = |meta| settings::zones::Parts {
            meta: Some(meta),
            records: None,
            included: BTreeMap::new(),
        };
        let mut parts = BTreeMap::new();
        if let Some(catalog) = catalog {
            let meta = std::path::Path::new(crate::ZONES_DIR)
                .join(catalog.as_str())
                .join(settings::zones::META);
            if let Some(bytes) = self
                .file_in(published.revision, record, &meta)
                .map_err(LoadRefused::Revision)?
            {
                let owned = String::from_utf8_lossy(&bytes).into_owned();
                parts.insert(catalog, part(std::borrow::Cow::Owned(owned)));
            }
        }
        parts.insert(id.clone(), part(text));
        let found = settings::zones::secondaries_in(
            &self.roots.config.path,
            &parts,
            published.server.zone_defaults(),
        )
        .map_err(LoadRefused::Files)?;
        Ok(found.into_iter().find(|secondary| secondary.id() == id))
    }
}

impl Locked<'_> {
    /// The secondary `id` of the revision of `published`, where it still asks for a copy at `apex`
    /// from `from`: a secondary at its id and at that apex, whose primaries name `from`. Where the
    /// revision holds no secondary at the id, or holds it at another apex than the copy that the
    /// book holds, the book drops that copy ([`Locked::forget_gone_copies`]).
    ///
    /// # Errors
    ///
    /// [`LoadRefused::Gone`] where it does not ask, and the read of the revision that failed.
    fn asks(
        &self,
        published: &Snapshot,
        id: &ZoneId,
        apex: &Name<'static>,
        from: SocketAddr,
    ) -> Result<settings::zones::SecondaryZone, LoadRefused> {
        let found = match published.secondaries.contains(id) {
            true => self.secondary_of(published, id)?,
            false => None,
        };
        let Some(secondary) = found else {
            self.forget_gone_copy(published, id);
            return Err(LoadRefused::Gone(CopyGone::Zone(id.clone())));
        };
        if !secondary.apex().wire().eq_ignore_ascii_case(apex.wire()) {
            self.forget_gone_copy(published, id);
            return Err(LoadRefused::Gone(CopyGone::Apex {
                id: id.clone(),
                apex: secondary.apex().clone(),
                copy: apex.clone(),
            }));
        }
        if !secondary.primaries().iter().any(|primary| *primary == from) {
            return Err(LoadRefused::Gone(CopyGone::Primary {
                id: id.clone(),
                from,
            }));
        }
        Ok(secondary)
    }

    /// Drop the copy of each secondary that `snapshot`, a revision just published, no longer
    /// holds, or holds at another apex, so a zone made again at the id never takes it.
    pub(in crate::command) fn forget_gone_copies(&self, snapshot: &Snapshot) {
        self.note_local_root(snapshot);
        self.zone_book().note_generations(snapshot);
        self.zone_book()
            .retain_copies(|id, held| still_held(snapshot, id, held));
    }

    /// [`Locked::forget_gone_copies`] for zone `id` alone.
    fn forget_gone_copy(&self, snapshot: &Snapshot, id: &ZoneId) {
        self.zone_book()
            .retain_copies(|held_id, held| held_id != id || still_held(snapshot, held_id, held));
    }

    /// The copy of zone `id` that the book holds.
    fn held_copy(&self, id: &ZoneId) -> Option<HeldCopy> {
        self.zone_book().held_copy(id)
    }

    /// Hold `copy`, whose zone has the digest `digest`, as the copy of zone `id` that a load
    /// committed, with what `load` kept of it, and give the copy that the book holds now. The
    /// deadline is the cell that the zone of the copy answers by, which takes the `expires` of the
    /// load: a new copy brings a cell of its own, and a load that finds its copy served moves the
    /// cell of that copy, as a check does. Where that move brings the deadline earlier, the count
    /// of the zones moves, so a reader of the published cells, which no publish wakes here, reads
    /// it again. The stamp is the one that the zone of the copy carries, whose last check then
    /// takes the end of the transfer of the load, after the deadline, as a check moves the two.
    fn keep_copy(
        &self,
        id: &ZoneId,
        copy: Arc<Copy>,
        digest: ContentDigest,
        load: Kept,
    ) -> HeldCopy {
        let before = copy.zone().copy_deadline().map(CopyDeadline::at);
        let deadline = cell_of(&copy, load.expires);
        if before.is_some_and(|before| deadline.at() < before) {
            self.moved_deadline();
        }
        let stamp = stamp_of(&copy, &load);
        let held = HeldCopy {
            copy,
            digest,
            deadline,
            stamp,
            start: None,
            key: load.key.map(Box::new),
            proof: load.proof,
            parent: load.parent,
        };
        self.zone_book().keep_copy(id, held.clone());
        held
    }

    /// Move the count of the zones, where a commit brought the deadline of a copy earlier with no
    /// publish.
    pub(in crate::command) fn moved_deadline(&self) {
        if let Some(live) = &self.live {
            live.moved_deadline();
        }
    }

    /// Publish `zones`, the set with a copy or with a copy stopped, through the hook of the zones.
    /// The revision stays, and the readers of a new revision do not wake.
    fn publish_copy_zones(&self, zones: zone::Zones) {
        if let Some(live) = &self.live {
            live.publish_zones(Arc::new(zones), |zones| {
                if let Some(commit) = &self.zones_commit {
                    commit.commit_zones(zones);
                }
            });
        }
    }
}

/// Whether `snapshot` still holds `held` as the copy of secondary `id`: a secondary at its id, at
/// the apex of the copy.
fn still_held(snapshot: &Snapshot, id: &ZoneId, held: &HeldCopy) -> bool {
    snapshot.secondaries.contains(id)
        && served_zone(snapshot, id).is_some_and(|zone| {
            zone.apex()
                .wire()
                .eq_ignore_ascii_case(held.copy.zone().apex().wire())
        })
}

/// The operator's zone `id` that `published` serves.
pub(in crate::command) fn served_zone<'s>(
    published: &'s Snapshot,
    id: &ZoneId,
) -> Option<&'s zone::Zone> {
    published
        .zones
        .iter()
        .find(|zone| zone.origin() == Origin::Operator && zone.id() == id)
}

/// The cell of the deadline that the zone of `copy` answers by, set to `expires`. Every copy that
/// the applier keeps has one, which its load or the start gave it. A copy with none gets a new
/// cell that its zone does not read, so the zone answers with no EDNS EXPIRE, and the book still
/// keeps a deadline.
fn cell_of(copy: &Copy, expires: SystemTime) -> CopyDeadline {
    debug_assert!(
        copy.zone().copy_deadline().is_some(),
        "a copy that the applier keeps answers by a deadline of its own"
    );
    match copy.zone().copy_deadline() {
        Some(cell) => {
            cell.set(expires);
            cell.clone()
        }
        None => CopyDeadline::new(expires),
    }
}

/// What a load gives the copy that the book keeps: the primary of the transfer, its transport, its
/// end, and the deadline that the load set. The parts of a load that it does not move out.
struct Kept {
    from: SocketAddr,
    over: StoredOver,
    transferred: SystemTime,
    expires: SystemTime,
    /// The key that signed the try of the load, which the header of the staged copy names.
    key: Option<Name<'static>>,
    /// The proof of the channel that the copy keeps ([`proof_of_load`]).
    proof: Option<u64>,
    /// The value of `zonemd` of a load with the word of the parent.
    parent: Option<ZonemdPolicy>,
    /// Whether nothing verified the ZONEMD of the copy.
    unverified: bool,
    /// Whether DNSSEC proved the ZONEMD that the digest of the copy matched.
    authenticated: bool,
}

impl Kept {
    fn of(load: &CopyLoad, ask: Option<&CopyAsk>, proof: Option<u64>) -> Self {
        let word = ask.and_then(|ask| ask.parent.as_ref());
        Self {
            from: load.from,
            over: StoredOver::Known(load.staged.over()),
            transferred: load.transferred,
            expires: load.expires,
            key: ask.and_then(|ask| ask.key.clone()),
            proof,
            parent: word.map(|_| load.zonemd),
            unverified: load.zonemd == ZonemdPolicy::Off,
            authenticated: word.is_some_and(|word| word.authenticated),
        }
    }
}

/// What a load lacks or keeps of its proof: whether the try is a whole transfer, and whether that
/// whole transfer can move the serial witness back once ([`ZonesHandle::held_copy_proof`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Proof {
    /// The copy lacks the proof of its key or of its channel, so each try is a whole transfer.
    pub whole: bool,
    /// The copy lacks the proof of its key, so the first whole copy under the key may move the
    /// serial witness back once. A channel alone never does.
    pub rekey: bool,
}

/// The proof of the channel that the copy of `load` keeps, against `published`, the revision in
/// force under the lock, and `held`, the copy before. A whole transfer over TLS or QUIC of a try
/// on a zone whose channel in force is encrypted proves the copy at the channel turn of the try,
/// which the lock checked. A load of differences keeps the proof of its base only where that base
/// holds a proof at the same turn. A load of no try, and a load over TCP, prove nothing.
fn proof_of_load(
    published: &Snapshot,
    load: &CopyLoad,
    ask: Option<&CopyAsk>,
    held: Option<&HeldCopy>,
) -> Option<u64> {
    let ask = ask?;
    let encrypted = matches!(load.staged.over(), CopyOver::Tls | CopyOver::Quic)
        && published.encrypted_secondaries.contains(&load.id);
    if !encrypted {
        return None;
    }
    match load.transfer {
        CopyTransfer::Whole => Some(ask.channel_turn),
        CopyTransfer::Incremental { .. } => held
            .and_then(HeldCopy::proof)
            .filter(|turn| *turn == ask.channel_turn),
    }
}

/// Whether the copy `held` of the zone `id` lacks the proof of its channel: the zone is a
/// secondary catalog zone of `published` whose own channel is TLS or QUIC, and no whole transfer
/// over that channel at `turn`, its channel turn now, proved the copy in this run. A start proves
/// no copy, so each such catalog asks a whole transfer after each start, and plans nothing until it
/// loads. Its members serve as they are.
pub(in crate::command) fn unencrypted(
    published: &Snapshot,
    id: &ZoneId,
    turn: u64,
    held: Option<&HeldCopy>,
) -> bool {
    published.secondary_catalogs.contains_key(id)
        && published.encrypted_secondaries.contains(id)
        && held.and_then(HeldCopy::proof) != Some(turn)
}

/// Whether the copy `held` is unproven under `key`, the `primary_key` in force: a key stands, and
/// the copy came unsigned or under another key, or no copy stands. A copy that the key in force
/// signed stays proven across a restart and across a zone turned off and on, since its file names
/// the key. Each try of an unproven zone is a whole transfer, its check moves no deadline, and the
/// first whole copy under the key that loads may move the serial witness back once.
pub(in crate::command) fn unproven(key: Option<&Name<'static>>, held: Option<&HeldCopy>) -> bool {
    key.is_some() && held.and_then(HeldCopy::key) != key
}

/// The stamp that the zone of `copy` carries, with its last check moved to the end of the transfer
/// of `load`. Every copy that a load keeps has one, which the load gave it or the copy that serves
/// carries. A copy with none gets a stamp of `load` that its zone does not carry.
fn stamp_of(copy: &Copy, load: &Kept) -> CopyStamp {
    debug_assert!(
        copy.zone().copy_stamp().is_some(),
        "a copy that a load keeps carries a stamp of its own"
    );
    let stamp = match copy.zone().copy_stamp() {
        Some(stamp) => {
            // The header on the disk now names this transfer, so a check before it counts for
            // nothing there, and the floor of the last check follows it.
            stamp.raise_floor(load.transferred);
            stamp.set_checked(load.transferred);
            stamp.clone()
        }
        None => CopyStamp::new(load.from, load.over, load.transferred, load.transferred),
    };
    stamp.set_unverified(load.unverified);
    stamp.set_authenticated(load.authenticated);
    stamp
}

/// `copy` with what the revision of `published` sets on the zone at its id
/// ([`Copy::with_values_of`]): its policy, whether it is on, and the values of its `zone.toml`,
/// such as `query_from` and `notify`.
fn with_served_values(published: &Snapshot, id: &ZoneId, copy: Copy) -> Copy {
    match served_zone(published, id) {
        Some(served) => copy.with_values_of(served),
        None => copy,
    }
}

/// The copy of the book, `held`, where the set of `published` serves its very zone at `id`: a load
/// that finds its copy served keeps the copy that serves, so the book and the set hold one zone.
fn served_copy(published: &Snapshot, held: Option<&HeldCopy>, id: &ZoneId) -> Option<Arc<Copy>> {
    let held = held?;
    let served = served_zone(published, id)?;
    std::ptr::eq(held.copy.zone(), served).then(|| Arc::clone(&held.copy))
}

/// The zone `id` that `published` serves, where it answers at `serial`: not stopped, with an SOA
/// of its own at that serial.
fn answering_at<'s>(
    published: &'s Snapshot,
    id: &ZoneId,
    serial: Serial,
) -> Option<&'s zone::Zone> {
    served_zone(published, id)
        .filter(|served| served.stopped().is_none())
        .filter(|served| served.held_soa().is_some_and(|soa| soa.serial == serial))
}

/// The digest of the zone `id` that `published`, the set in force under the lock, serves where it
/// answers at `serial`. `early_digest` is the digest of the zone that `early`, the set read before
/// the lock, served, which holds where both sets hold the very same zone: `early` keeps it alive,
/// so its place is not another zone's. Else the digest costs a pass over the zone under the lock.
fn serving_under_lock(
    published: &Snapshot,
    early: Option<&Snapshot>,
    early_digest: Option<ContentDigest>,
    id: &ZoneId,
    serial: Serial,
) -> Option<ContentDigest> {
    let served = answering_at(published, id, serial)?;
    let before = early.and_then(|early| answering_at(early, id, serial));
    if before.is_some_and(|before| std::ptr::eq(before, served)) {
        return early_digest;
    }
    hooks::digest_under_lock();
    Some(served.digest())
}

/// The whole seconds from `from` to `to`, rounded up, at most `u32::MAX`, and 0 where `to` is not
/// after `from`: the expire that a deadline at `to` needs from `from`.
pub(in crate::command) fn seconds_until(from: SystemTime, to: SystemTime) -> u32 {
    let span = to.duration_since(from).unwrap_or_default();
    let seconds = span.as_secs() + u64::from(span.subsec_nanos() > 0);
    u32::try_from(seconds).unwrap_or(u32::MAX)
}

/// The refusal of a load for the refusal of its set.
fn set_refused(refused: SetRefused) -> LoadRefused {
    match refused {
        SetRefused::Zones(error) => LoadRefused::Set(error),
        SetRefused::Files(error) => LoadRefused::Files(error),
    }
}

/// E, the expire of the SOA of `zone` after the clamps of the bounds of `secondary`, in seconds:
/// the largest EXPIRE that this server tells its own secondaries.
pub(in crate::command) fn expire_of(
    secondary: &settings::zones::SecondaryZone,
    zone: &zone::Zone,
) -> u32 {
    let expire = CopyTimers::of(zone.soa(), secondary.bounds())
        .expire()
        .as_secs();
    u32::try_from(expire).unwrap_or(u32::MAX)
}

impl ZonesHandle<'_> {
    /// The secondary zones of the revision of `published`, in the order of their ids, each with
    /// its primaries and the bounds of its timers from its `zone.toml` and the `[zones]` of that
    /// revision: what the refresh task of a secondary follows. It reads the record of the revision
    /// once and holds each file of the revision to it, and takes no lock of the applier.
    ///
    /// # Errors
    ///
    /// The `zone.toml` of a secondary of the revision that does not read
    /// ([`LoadRefused::Revision`] or [`LoadRefused::Files`]).
    pub fn secondaries(
        self,
        published: &Snapshot,
    ) -> Result<Vec<settings::zones::SecondaryZone>, LoadRefused> {
        let mut ids: Vec<&ZoneId> = published.secondaries.iter().collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        ids.sort_unstable();
        // The record of a revision with many zones takes long to read, so every zone shares one read.
        let record = self
            .manager
            .recorded_generation(published.revision)
            .map_err(LoadRefused::Revision)?;
        let mut found = Vec::with_capacity(ids.len());
        for id in ids {
            found.extend(
                self.manager
                    .secondary_held(published, record.as_ref(), id)?,
            );
        }
        Ok(found)
    }

    /// The secondary zone `id` of the revision of `published`, as [`ZonesHandle::secondaries`]
    /// gives it, with the `zone.toml` of that zone read, and for a member of a secondary catalog
    /// zone the `zone.toml` of its catalog too. `None` where the revision holds no secondary at the
    /// id. It takes no lock of the applier.
    ///
    /// # Errors
    ///
    /// The `zone.toml` of the zone that does not read ([`LoadRefused::Revision`] or
    /// [`LoadRefused::Files`]).
    pub fn secondary(
        self,
        published: &Snapshot,
        id: &ZoneId,
    ) -> Result<Option<settings::zones::SecondaryZone>, LoadRefused> {
        if !published.secondaries.contains(id) {
            return Ok(None);
        }
        self.manager.secondary_of(published, id)
    }
}
