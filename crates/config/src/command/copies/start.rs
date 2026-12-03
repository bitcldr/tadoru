//! The start of the secondary zones: the copy of each secondary of the revision, read from
//! `secondary.zone` by the rules of a copy, judged by the serve gate with the rows of step 2 of a
//! load, and put into the set that the start serves, after the replay of the journals.
//!
//! - No copy: the zone serves as the revision builds it, with no copy (`unloaded`).
//! - A copy that does not read: a copy that is damaged goes to `secondary.zone.damaged`, any other
//!   stays where it is, and the zone starts with no copy.
//! - A copy past its deadline: the set holds the zone stopped `expired`, and the book the copy.
//! - A copy that the witness takes, its serial and its digest or a serial ahead: it serves, and a
//!   row that it needs is written before the publish. A start with nothing changed writes none.
//! - A copy at a served serial with other records, or behind the row: the zone is stopped
//!   `witness-behind`, and no move of a serial is queued, because the serial is its primary's.
//! - A stop of the witness, or a stop of the start that already holds the zone: the zone is
//!   stopped with that reason, and the book holds the copy.
//!
//! The start also deletes each temporary file that a crash left beside a copy, and the copy and
//! the check of each zone that is no longer a secondary of the revision.

use std::collections::BTreeSet;
use std::sync::Arc;

use zone::copy::CopyDeadline;
use zone::{ZoneId, Zones};
use zone_store::secondary_copies::Stored;

use super::{
    HeldCopy, LoadRefused, STOP_EXPIRED, STOP_SETTINGS_UNREAD, STOP_WITNESS_BEHIND, expire_of,
    seconds_until, served_zone,
};
use crate::command::witness::copies::{CopyJudged, CopyRow};
use crate::command::{CommandError, Locked};
use crate::live::Snapshot;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The copies that the set of a start took, which the book holds once the start publishes.
#[derive(Debug, Default)]
#[must_use]
pub(in crate::command) struct StartCopies {
    kept: Vec<(ZoneId, HeldCopy)>,
}

impl StartCopies {
    /// Whether the start took no copy, so its set is the one that the revision builds.
    pub(in crate::command) fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }
}

/// What the gate of the start does with one copy.
enum Fate {
    /// It serves, with the row that it writes first where it needs one.
    Serves(Option<CopyRow>),
    /// It is stopped with the reason, and the book holds it.
    Stopped(Arc<str>),
}

/// A copy that the start read, with what it does.
struct Read {
    id: ZoneId,
    held: HeldCopy,
    fate: Fate,
}

impl Locked<'_> {
    /// The copy of each secondary of `snapshot` put into its set, as the module documentation
    /// says, at `now`, the wall clock of the start. The rows that a copy needs are written before
    /// the caller publishes. The book takes the copies with [`Locked::keep_start_copies`], once
    /// the publish worked.
    ///
    /// # Errors
    ///
    /// The failed write of a row. The start refuses then, as for a row of its serve gate.
    pub(in crate::command) fn copies_at_start(
        &self,
        snapshot: &mut Snapshot,
        now: i64,
    ) -> Result<StartCopies, CommandError> {
        let state_root = &self.roots.state.path;
        let secondaries: BTreeSet<ZoneId> = snapshot.secondaries.iter().cloned().collect();
        self.sweep_left_copies(&secondaries);
        let mut read = Vec::new();
        for id in &secondaries {
            let Some(served) = served_zone(snapshot, id) else {
                continue;
            };
            match zone_store::secondary_copies::remove_strays(state_root, id) {
                Ok(strays) if !strays.is_empty() => {
                    tracing::info!(zone = %id, files = ?strays, "the start deleted the temporary files of a copy that a crash left");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(zone = %id, %error, "the start could not delete the temporary files of a copy")
                }
            }
            let Some(stored) = self.stored_copy(id, served.apex()) else {
                continue;
            };
            read.push(self.judged_at_start(snapshot, id, stored, now));
        }
        let (zones, taken) = taken_into(self, snapshot, read);
        for one in &taken {
            if let Fate::Serves(Some(row)) = &one.fate {
                self.write_copy_row(&one.id, row).map_err(|error| {
                    CommandError::Storage(state::StoreError::Failed {
                        operation: "writing the serial witness of a copy of the start",
                        problem: error.to_string(),
                    })
                })?;
            }
        }
        snapshot.zones = Arc::new(zones);
        Ok(StartCopies {
            kept: taken.into_iter().map(|one| (one.id, one.held)).collect(),
        })
    }

    /// Hold each copy of `copies` in the book, once the start published the set that took them.
    pub(in crate::command) fn keep_start_copies(&self, copies: StartCopies) {
        for (id, held) in copies.kept {
            self.zone_book().keep_copy(&id, held);
        }
    }

    /// Delete the copy and the check of each zone directory of the state root whose zone is not
    /// a secondary of `secondaries`, so a zone made again at the id never takes it.
    fn sweep_left_copies(&self, secondaries: &BTreeSet<ZoneId>) {
        match zone_store::secondary_copies::remove_all_but(&self.roots.state.path, secondaries) {
            Ok(swept) => {
                for id in swept.removed() {
                    tracing::info!(zone = %id, "the start deleted the copy of a zone that is no longer a secondary zone");
                }
                for (id, error) in swept.failed() {
                    tracing::warn!(zone = %id, %error, "the start could not delete the copy of a zone that is no longer a secondary zone");
                }
            }
            Err(error) => {
                tracing::warn!(%error, "the start could not look for the copies of zones that are no longer secondary zones")
            }
        }
    }

    /// The copy of zone `id` at `apex` on the disk, or `None` where there is none or it does not
    /// read. A copy that is damaged goes aside to `secondary.zone.damaged`.
    fn stored_copy(&self, id: &ZoneId, apex: &dns_proto::Name<'static>) -> Option<Stored> {
        let state_root = &self.roots.state.path;
        let unread = match zone_store::secondary_copies::read(state_root, id, apex) {
            Ok(stored) => {
                if let Some(unchecked) = stored.as_ref().and_then(Stored::unchecked) {
                    tracing::warn!(zone = %id, reason = %unchecked, "the last check of the copy of a secondary zone counts for nothing, so the copy serves to the deadline of its load");
                }
                return stored;
            }
            Err(unread) => unread,
        };
        let path = zone_store::secondary_copies::path(state_root, id);
        let moved = match unread.damaged() {
            true => zone_store::secondary_copies::set_aside(state_root, id).map_err(|error| {
                tracing::warn!(zone = %id, %error, "the copy of a secondary zone could not be moved aside");
            }),
            false => Ok(false),
        };
        tracing::warn!(
            zone = %id,
            file = %path.display(),
            reason = %unread,
            moved_aside = moved.unwrap_or(false),
            "the copy of a secondary zone does not read, so the zone starts with no copy"
        );
        None
    }

    /// What the gate of the start does with `stored`, the copy of zone `id` on the disk.
    fn judged_at_start(&self, snapshot: &Snapshot, id: &ZoneId, stored: Stored, now: i64) -> Read {
        let header = stored.header();
        let (from, transferred, expires) = (header.from(), header.transferred(), header.expires());
        let deadline = stored.deadline();
        let mut copy = stored.into_copy();
        let served = served_zone(snapshot, id);
        if let Some(served) = served {
            copy = copy.with_values_of(served);
        }
        let digest = copy.zone().digest();
        let held = HeldCopy {
            copy: Arc::new(copy),
            digest,
            deadline: CopyDeadline::new(deadline),
            from,
        };
        let zone = held.copy.zone();
        // A stop of the start that holds the zone already, such as one of its recovery, holds
        // its copy too. A stop of the witness lasts, so it comes first, and no other stop hides it.
        let held_back = served
            .and_then(zone::Zone::stopped)
            .filter(|reason| *reason != zone::Zone::UNLOADED);
        let witness_stop = self.copy_witness_stop(zone);
        let fate = if let Some(reason) = held_back {
            Fate::Stopped(Arc::from(match &witness_stop {
                Some(stop) => crate::command::witness::with_witness_stop(reason, stop),
                None => String::from(reason),
            }))
        } else if let Some(stop) = witness_stop {
            Fate::Stopped(Arc::from(stop))
        } else if held
            .deadline
            .expired(crate::command::witness::system_time(now))
        {
            tracing::warn!(zone = %id, apex = %zone.apex(), deadline = %file_io::moment::to_datetime(deadline), "the copy of a secondary zone expired");
            Fate::Stopped(Arc::from(STOP_EXPIRED))
        } else {
            // The expire after the clamps of the revision, and the deadline that the load set, as
            // the load judged the copy. Settings that do not read, or a revision that holds no
            // definition of the secondary, keep the copy stopped: an expire of no clamp would let
            // it serve under a largest EXPIRE that the row does not cover.
            match self.secondary_settings(snapshot, id) {
                Err(reason) => Fate::Stopped(Arc::from(reason)),
                Ok(secondary) => {
                    let expire =
                        expire_of(&secondary, zone).max(seconds_until(transferred, expires));
                    self.judged_copy(zone, digest, expire, now)
                }
            }
        };
        if let Fate::Stopped(reason) = &fate
            && reason.as_ref() != STOP_EXPIRED
        {
            tracing::warn!(zone = %id, %reason, "the copy of a secondary zone does not serve");
        }
        Read {
            id: id.clone(),
            held,
            fate,
        }
    }

    /// The settings of the secondary `id` of the revision of `snapshot`, or the reason of the stop
    /// of its copy where they do not read or the revision holds no definition of it.
    fn secondary_settings(
        &self,
        snapshot: &Snapshot,
        id: &ZoneId,
    ) -> Result<crate::zones::SecondaryZone, String> {
        match self.secondary_of(snapshot, id) {
            Ok(Some(secondary)) => Ok(secondary),
            Ok(None) => Err(unread_settings(
                id,
                "the revision holds no definition of the zone",
            )),
            Err(error) => Err(unread_settings(id, &error.to_string())),
        }
    }

    /// The fate of a copy that the gate judges, with its expire after the clamps.
    fn judged_copy(
        &self,
        zone: &zone::Zone,
        digest: zone::ContentDigest,
        expire: u32,
        now: i64,
    ) -> Fate {
        match self.judge_copy(zone, digest, expire, now) {
            Ok(CopyJudged::Unjudged) => Fate::Serves(None),
            // `Same` with a row where the clamps or the deadline of the load raise the largest
            // EXPIRE of the row, as a load raises it; a start with nothing changed has none.
            Ok(CopyJudged::Same { expire }) => Fate::Serves(expire),
            Ok(CopyJudged::Row(row)) => Fate::Serves(Some(row)),
            Err(LoadRefused::Witness { reason }) => Fate::Stopped(Arc::from(reason)),
            Err(refused) => Fate::Stopped(Arc::from(format!("{STOP_WITNESS_BEHIND}: {refused}"))),
        }
    }
}

/// The reason of the stop of the copy of secondary `id` whose settings did not read at a start,
/// for `why`. A check that works, which reads the settings again, and the next load serve again.
fn unread_settings(id: &ZoneId, why: &str) -> String {
    format!(
        "{STOP_SETTINGS_UNREAD}: the settings of secondary zone {id} did not read at the start, so \
         its copy does not serve until a check that works or a new copy: {why}"
    )
}

#[cfg(test)]
thread_local! {
    /// Whether a refusal of the set of a start names no copy, so the copies go in one at a time.
    static NAMES_NOTHING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the refusals of the sets of the starts of this thread name no copy where `nothing`.
#[cfg(test)]
pub(in crate::command) fn refusals_name_nothing(nothing: bool) {
    NAMES_NOTHING.with(|cell| cell.set(nothing));
}

/// Why the set of a start refused copies: a rule of a set of zones, or a check across the files.
enum Refusal {
    Zones(zone::ZoneError),
    Files(crate::error::ConfigError),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Zones(error) => error.fmt(f),
            Self::Files(error) => error.fmt(f),
        }
    }
}

impl Refusal {
    /// The place in `read` of the copy that this refusal names, where it names one: the copy that
    /// holds the target of a record that the rule refuses, the copy that the words of the rule name
    /// first, or the copy whose directory holds the file of a check across the files.
    /// `base` is the set that the copies go into.
    fn names(&self, read: &[Read], base: &Zones, config_root: &std::path::Path) -> Option<usize> {
        #[cfg(test)]
        if NAMES_NOTHING.with(std::cell::Cell::get) {
            return None;
        }
        match self {
            Self::Zones(error) => {
                let target = match error {
                    zone::ZoneError::TargetIsAlias { target, .. }
                    | zone::ZoneError::TargetBelowDname { target, .. }
                    | zone::ZoneError::AnameToAname { target, .. } => Some(target),
                    _ => None,
                };
                if let Some(target) = target {
                    return holder_of(target, base, read);
                }
                let words = error.to_string();
                read.iter().position(|one| {
                    words.starts_with(&format!("zone {}:", one.id))
                        || words.starts_with(&format!("zone {} ", one.id))
                })
            }
            Self::Files(error) => {
                let zones = config_root.join(crate::zones::DIR);
                read.iter()
                    .position(|one| error.file.starts_with(zones.join(one.id.as_str())))
            }
        }
    }
}

/// The place in `read` of the copy that holds `target` in the set that was tried, `base` with each
/// copy of `read` in place of its zone, where that holder is a copy that serves. The holder is the
/// zone that the lookup of that set covers the target with (`Zones::covering_query`): the zone that
/// is on with the longest apex at or above it, a primary or a copy. A copy has the apex of the zone
/// that it replaces, and takes whether it is on from it, so the holder is the longer of the copies
/// that are on and the zone of `base` that covers the target where no copy replaces it. `None`
/// where the holder is not a copy, or is one that is stopped, which holds its name alone: the
/// refusal then names no copy.
fn holder_of(target: &dns_proto::Name<'static>, base: &Zones, read: &[Read]) -> Option<usize> {
    let length = |zone: &zone::Zone| zone.apex().label_count();
    let in_base = base
        .covering_query(target)
        .filter(|zone| !read.iter().any(|one| one.id == *zone.id()))
        .map(length);
    let (at, copy) = read
        .iter()
        .enumerate()
        .filter(|(_, one)| one.held.copy.zone().enabled())
        .filter(|(_, one)| target.is_subdomain_of(one.held.copy.zone().apex()))
        .max_by_key(|(_, one)| length(one.held.copy.zone()))?;
    let longer = in_base.is_none_or(|base| base < length(copy.held.copy.zone()));
    (longer && matches!(copy.fate, Fate::Serves(_))).then_some(at)
}

/// The set of `snapshot` with each copy of `read` in place of its zone, checked as a set and
/// across the files, and the copies that it took. The set takes the zone of a copy that serves by
/// its `Arc`, so the set and the book hold one zone. A copy that is stopped goes in as its zone
/// stopped (`Zone::stopped_from`), which holds its name alone and copies no record, so the checks
/// read it as the set serves it, and the book holds the copy. Where the set is refused, the copy
/// that the refusal names is left out, and the rest go in again as one set. Where a refusal names
/// no copy, the copies go in one at a time, in the order of their ids. A copy left out starts with
/// no copy, with a warning. Its file stays for the start, and the refresh task of the secondaries
/// deletes it at its first read, because the book holds no copy of the zone. The zone then takes a
/// new copy from its primaries.
fn taken_into(locked: &Locked<'_>, snapshot: &Snapshot, read: Vec<Read>) -> (Zones, Vec<Read>) {
    let with = |zones: &Zones, read: &[Read]| -> Result<Zones, Refusal> {
        let shared: Vec<Arc<zone::Zone>> = read
            .iter()
            .map(|one| match &one.fate {
                Fate::Serves(_) => Arc::clone(one.held.copy.shared_zone()),
                Fate::Stopped(reason) => {
                    Arc::new(one.held.copy.zone().stopped_from(Arc::clone(reason)))
                }
            })
            .collect();
        let set = zones.with_shared_zones(shared).map_err(Refusal::Zones)?;
        crate::cross_file::check_zones(
            &locked.roots.config.path,
            Some(&snapshot.node),
            &snapshot.server,
            &set,
            &snapshot.stubs,
        )
        .map_err(Refusal::Files)?;
        Ok(set)
    };
    let left_out = |one: &Read, reason: &Refusal| {
        tracing::warn!(zone = %one.id, %reason, "the copy of a secondary zone breaks a rule of the set of zones, so the zone starts with no copy");
    };
    let zones = Zones::clone(&snapshot.zones);
    let mut read = read;
    loop {
        if read.is_empty() {
            return (zones, read);
        }
        let refusal = match with(&zones, &read) {
            Ok(set) => return (set, read),
            Err(refusal) => refusal,
        };
        let Some(at) = refusal.names(&read, &zones, &locked.roots.config.path) else {
            break;
        };
        left_out(&read.remove(at), &refusal);
    }
    let mut set = zones;
    let mut taken = Vec::new();
    for one in read {
        match with(&set, std::slice::from_ref(&one)) {
            Ok(with_one) => {
                set = with_one;
                taken.push(one);
            }
            Err(reason) => left_out(&one, &reason),
        }
    }
    (set, taken)
}
