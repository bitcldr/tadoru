//! The start of the secondary zones: the copy of each secondary of the revision, read from
//! `secondary.zone` by the rules of a copy, judged by the serve gate with the rows of step 2 of a
//! load, and put into the set that the start serves, after the replay of the journals.
//!
//! - No copy: the zone serves as the revision builds it, with no copy (`unloaded`).
//! - A copy that does not read: a copy that is damaged goes to `secondary.zone.damaged`, any other
//!   stays where it is, and the zone starts with no copy.
//! - The ZONEMD verification of the copy (RFC 8976 section 1.2), where the value of `zonemd` in
//!   force is not `off`: the digest alone, with no DNSSEC part and no clock of a signature. The
//!   mark of the copy says what a failure means. A copy marked `verified` that does not verify by
//!   the same pair was changed on the disk: it goes to `secondary.zone.damaged`, and the zone
//!   starts with no copy. A copy with any other mark, or none, that its verification refuses under
//!   the value in force serves all the same, with a warning, and the refresh task tries the zone at
//!   once ([`StartCheck::doubted`]). The start writes no mark.
//! - A copy past its deadline: the set holds the zone stopped `expired`, and the book the copy.
//! - A copy that the witness takes, its serial and its digest or a serial ahead: it serves, and a
//!   row that it needs is written before the publish. A start with nothing changed writes none.
//! - A copy at a served serial with other records, or behind the row: the zone is stopped
//!   `witness-behind`, and no move of a serial is queued, because the serial is its primary's.
//! - A stop of the witness, or a stop of the start that already holds the zone: the zone is
//!   stopped with that reason, and the book holds the copy.
//!
//! The start also deletes each temporary file that a crash left beside a copy, and the copy and
//! the check of each zone that is no longer a secondary or the local root of the revision. The copy
//! of the local root starts after the copies of the secondaries ([`super::root`]).
//!
//! The read, the build and the verification of the copies run in parallel, one job for each copy,
//! at most [`std::thread::available_parallelism`] at once with the thread of the start among them
//! ([`workers`]). Each job holds the text of its copy until the copy is built, and the forms of its
//! records while it hashes. The logs, the metrics and each move of a file run on the thread of the
//! start, in the order of the ids, once every job ended. The start publishes once, after them.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use dns_proto::Name;
use zone::copy::{CopyDeadline, CopyMark, CopyStamp};
use zone::zonemd::ZonemdOutcome;
use zone::{ZoneId, Zones};
use zone_store::secondary_copies::{CopyUnread, PlaceError, Stored};

use super::{
    HeldCopy, LoadRefused, STOP_EXPIRED, STOP_SETTINGS_UNREAD, STOP_WITNESS_BEHIND, expire_of,
    seconds_until, served_zone,
};
use crate::command::witness::copies::{CopyJudged, CopyRow};
use crate::command::{CommandError, Locked};
use settings::live::Snapshot;
use settings::local_root_state::StartCheck;
use settings::zonemd_check::{Verification, judged, pair_of};
use settings::zones::{SecondaryZone, ZonemdPolicy};

mod workers;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod fates_tests;

/// The copies that the set of a start took, which the book holds once the start publishes.
#[derive(Debug, Default)]
#[must_use]
pub(in crate::command) struct StartCopies {
    kept: Vec<(ZoneId, HeldCopy)>,
    /// The copy of the local root that the start took, which never makes the start publish.
    root: Option<settings::local_root_state::HeldRoot>,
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

/// The copy of one secondary that the start reads: its zone, its apex, and the value of `zonemd`
/// in force, `None` where the settings of the zone did not read, so no verification runs and the
/// copy is stopped.
struct Job {
    id: ZoneId,
    apex: Name<'static>,
    policy: Option<ZonemdPolicy>,
}

/// What the job of one copy gave: its read, and its verification where the value is not `off`.
struct Done {
    read: Result<Option<Stored>, CopyUnread>,
    verification: Option<Verification>,
}

/// The read of the copy of `job` under `state_root`, its build, and its ZONEMD verification where
/// the value of `job` is known and not `off`. It runs on a thread of the start: it logs nothing,
/// counts nothing and moves no file. The text of the copy goes once the copy is built, inside the
/// read.
fn read_and_verify(state_root: &Path, job: &Job) -> Done {
    #[cfg(test)]
    hooks_of_the_start::at_read(state_root);
    let read = zone_store::secondary_copies::read_at_start(state_root, &job.id, &job.apex);
    let verification = match (&read, job.policy) {
        (Ok(Some(stored)), Some(policy)) if policy != ZonemdPolicy::Off => {
            Some(Verification::of(stored.copy()))
        }
        _ => None,
    };
    #[cfg(test)]
    if verification.is_some() {
        hooks_of_the_start::at_verified(state_root);
    }
    Done { read, verification }
}

/// What the start does with a copy, by its mark and its ZONEMD verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Verdict {
    /// The copy goes on to the gate of the start.
    Goes,
    /// The copy goes on and serves where the gate lets it, with a warning that names the reason,
    /// and a try starts at once.
    Doubted(&'static str),
    /// The disk changed a copy that a load verified: it goes to `secondary.zone.damaged`, and the
    /// zone starts with no copy.
    Damaged,
}

/// The verdict on a copy marked `mark`, `None` for a copy with no mark, whose verification found
/// `outcome`, judged as `judged` under the value of the start, which is not `off`. A copy marked
/// `verified` needs `Verified` by the same pair. Any other copy is judged as a try judges it, and
/// a refusal only doubts it, because no build verified it.
pub(in crate::command) fn verdict(
    mark: Option<CopyMark>,
    outcome: &ZonemdOutcome,
    judged: Result<CopyMark, &'static str>,
) -> Verdict {
    match mark {
        Some(CopyMark::Verified { scheme, algorithm }) => match outcome {
            ZonemdOutcome::Verified {
                scheme: found,
                algorithm: by,
            } if *found == scheme && *by == algorithm => Verdict::Goes,
            _ => Verdict::Damaged,
        },
        _ => match judged {
            Ok(_) => Verdict::Goes,
            Err(reason) => Verdict::Doubted(reason),
        },
    }
}

/// A pair of scheme and algorithm as `1/1`, or `none`.
fn pair_word(pair: Option<(u8, u8)>) -> String {
    pair.map_or_else(
        || String::from("none"),
        |(scheme, algorithm)| format!("{scheme}/{algorithm}"),
    )
}

/// What the start does with a copy that it read, after its verification.
enum Checked {
    /// The copy goes on to the gate, with what the start found of it.
    Goes(Option<StartCheck>),
    /// The copy went aside, or its move did not finish, and the zone starts with no copy.
    SetAside,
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
        let mut kept = secondaries.clone();
        kept.extend(snapshot.local_root.as_ref().map(|root| root.id().clone()));
        self.sweep_left_copies(&kept);
        let mut jobs = Vec::new();
        let mut settings = Vec::new();
        for id in &secondaries {
            let Some(served) = served_zone(snapshot, id) else {
                continue;
            };
            match zone_store::secondary_copies::remove_strays(state_root, id) {
                Ok(strays) if !strays.is_empty() => {
                    tracing::info!(zone = %id, files = ?strays, "the start deleted the temporary files of a copy that a crash left");
                }
                Ok(_) => {}
                Err(error) if held_back(&error) => {
                    tracing::error!(zone = %id, %error, "the start could not delete the temporary files of a copy")
                }
                Err(error) => {
                    tracing::warn!(zone = %id, %error, "the start could not delete the temporary files of a copy")
                }
            }
            let secondary = self.secondary_settings(snapshot, id);
            jobs.push(Job {
                id: id.clone(),
                apex: served.apex().clone(),
                policy: secondary.as_ref().ok().map(SecondaryZone::zonemd),
            });
            settings.push(secondary);
        }
        #[cfg(test)]
        let workers = hooks_of_the_start::workers().unwrap_or_else(workers::available);
        #[cfg(not(test))]
        let workers = workers::available();
        let done = workers::each(
            &jobs,
            workers,
            &|job: &Job| read_and_verify(state_root, job),
            &|_| true,
        )
        .ok_or_else(|| {
            CommandError::Storage(state::StoreError::Failed {
                operation: "reading the copies of the secondary zones at a start",
                problem: String::from("the read of a copy gave no result"),
            })
        })?;
        let at = crate::command::witness::system_time(now);
        let mut read = Vec::new();
        for ((job, secondary), done) in jobs.into_iter().zip(settings).zip(done) {
            let Some(stored) = self.stored_copy(&job.id, done.read) else {
                continue;
            };
            let Checked::Goes(start) = self.checked_at_start(&job, &stored, done.verification, at)
            else {
                continue;
            };
            read.push(self.judged_at_start(snapshot, &job.id, stored, secondary, start, now));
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
        // The copy of the local root, counted with the set that took the copies.
        let root = self.root_at_start(snapshot, &zones, now)?;
        snapshot.zones = Arc::new(zones);
        Ok(StartCopies {
            kept: taken.into_iter().map(|one| (one.id, one.held)).collect(),
            root,
        })
    }

    /// Hold each copy of `copies` in the book, once the start published the set that took them,
    /// and the copy of the local root with the next generation ([`Locked::keep_start_root`]).
    pub(in crate::command) fn keep_start_copies(&self, copies: StartCopies) {
        for (id, held) in copies.kept {
            self.zone_book().keep_copy(&id, held);
        }
        self.keep_start_root(copies.root);
    }

    /// Delete the copy and the check of each zone directory of the state root whose zone is not
    /// in `kept`, the secondaries and the local root of the revision, so a zone made again at the
    /// id never takes it.
    fn sweep_left_copies(&self, kept: &BTreeSet<ZoneId>) {
        match zone_store::secondary_copies::remove_all_but(&self.roots.state.path, kept) {
            Ok(swept) => {
                for id in swept.removed() {
                    tracing::info!(zone = %id, "the start deleted the copy of a zone that is no longer a secondary zone");
                }
                for (id, error) in swept.failed() {
                    match held_back(error) {
                        true => {
                            tracing::error!(zone = %id, %error, "the start could not delete the copy of a zone that is no longer a secondary zone")
                        }
                        false => {
                            tracing::warn!(zone = %id, %error, "the start could not delete the copy of a zone that is no longer a secondary zone")
                        }
                    }
                }
            }
            Err(error) => {
                tracing::warn!(%error, "the start could not look for the copies of zones that are no longer secondary zones")
            }
        }
    }

    /// The copy of zone `id` on the disk that `read` gave, or `None` where there is none or it
    /// does not read. A copy that is damaged goes aside to `secondary.zone.damaged`.
    fn stored_copy(&self, id: &ZoneId, read: Result<Option<Stored>, CopyUnread>) -> Option<Stored> {
        let state_root = &self.roots.state.path;
        let unread = match read {
            Ok(stored) => {
                if let Some(unchecked) = stored.as_ref().and_then(Stored::unchecked) {
                    tracing::warn!(zone = %id, reason = %unchecked, "the last check of the copy of a secondary zone counts for nothing, so the copy serves to the deadline of its load");
                }
                return stored;
            }
            Err(unread) => unread,
        };
        let path = zone_store::secondary_copies::path(state_root, id);
        if let CopyUnread::Place(place @ PlaceError::MountPoint(_)) = &unread {
            tracing::error!(zone = %id, file = %path.display(), reason = %place, "a mount stands at the directory of a secondary zone, so the start takes no copy there and the zone starts with no copy");
            return None;
        }
        let moved = match unread.damaged() {
            true => zone_store::secondary_copies::set_aside(state_root, id).map_err(|error| match held_back(&error) {
                true => tracing::error!(zone = %id, %error, "the copy of a secondary zone could not be moved aside"),
                false => tracing::warn!(zone = %id, %error, "the copy of a secondary zone could not be moved aside"),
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

    /// The ZONEMD verification of `stored`, the copy of `job` on the disk, judged at `at` by its
    /// mark, as the module documentation says, and counted in the metrics. `verification` is what
    /// the job of the copy found. A copy that the verification shows damaged goes aside to
    /// `secondary.zone.damaged`, and the zone starts with no copy also where that move fails, so
    /// the copy never serves.
    fn checked_at_start(
        &self,
        job: &Job,
        stored: &Stored,
        verification: Option<Verification>,
        at: SystemTime,
    ) -> Checked {
        let Some(policy) = job.policy else {
            return Checked::Goes(None);
        };
        let mark = stored.header().mark();
        if policy == ZonemdPolicy::Off {
            return Checked::Goes(Some(StartCheck::new(
                policy,
                None,
                false,
                mark == Some(CopyMark::Off),
            )));
        }
        let verification = verification.unwrap_or_else(|| Verification::of(stored.copy()));
        let serial = stored.copy().zone().soa().serial;
        let judged = judged(policy, verification, serial, at);
        let state_root = &self.roots.state.path;
        let file = zone_store::secondary_copies::path(state_root, &job.id);
        let id = &job.id;
        let reported = &judged.reported;
        let reason = reported
            .outcome
            .reason()
            .unwrap_or_else(|| reported.outcome.as_str());
        match verdict(mark, &judged.verification.outcome, judged.judged) {
            Verdict::Goes => Checked::Goes(Some(StartCheck::new(
                policy,
                Some(judged.reported.clone()),
                false,
                mark.is_some() && judged.judged.ok() == mark,
            ))),
            Verdict::Doubted(reason) => {
                tracing::warn!(
                    zone = %id,
                    file = %file.display(),
                    mark = %mark.map_or_else(|| String::from("none"), |mark| mark.to_string()),
                    reason = %reason,
                    detail = %reported.detail,
                    "a saved copy of a zone that no build verified fails its ZONEMD verification, so it serves and a try starts at once"
                );
                Checked::Goes(Some(StartCheck::new(
                    policy,
                    Some(judged.reported.clone()),
                    true,
                    false,
                )))
            }
            Verdict::Damaged => {
                let moved = zone_store::secondary_copies::set_aside(state_root, id).map_err(|error| match held_back(&error) {
                    true => tracing::error!(zone = %id, %error, "the copy of a secondary zone could not be moved aside, so the move did not finish and the copy can stand at either name"),
                    false => tracing::warn!(zone = %id, %error, "the copy of a secondary zone could not be moved aside, so the move did not finish and the copy can stand at either name"),
                });
                tracing::warn!(
                    zone = %id,
                    file = %file.display(),
                    expected = %pair_word(mark.and_then(|mark| match mark {
                        CopyMark::Verified { scheme, algorithm } => Some((scheme.value(), algorithm.value())),
                        _ => None,
                    })),
                    observed = %pair_word(pair_of(&judged.verification.outcome)),
                    reason = %reason,
                    detail = %reported.detail,
                    moved_aside = moved.unwrap_or(false),
                    "the saved copy of a zone fails its ZONEMD verification, so the zone starts with no copy and a try starts at once"
                );
                Checked::SetAside
            }
        }
    }

    /// What the gate of the start does with `stored`, the copy of zone `id` on the disk, whose
    /// settings are `secondary`, and of which the start found `start`.
    fn judged_at_start(
        &self,
        snapshot: &Snapshot,
        id: &ZoneId,
        stored: Stored,
        secondary: Result<SecondaryZone, String>,
        start: Option<StartCheck>,
        now: i64,
    ) -> Read {
        let header = stored.header();
        let (from, transferred, expires) = (header.from(), header.transferred(), header.expires());
        let deadline = stored.deadline();
        let key = header.key().cloned().map(Box::new);
        // The last check where `secondary.checked` gave the deadline, and else the transfer.
        let stamp = CopyStamp::new(from, transferred, stored.checked().unwrap_or(transferred));
        let mut copy = stored.into_copy();
        let served = served_zone(snapshot, id);
        if let Some(served) = served {
            copy = copy.with_values_of(served);
        }
        let digest = copy.zone().digest();
        // The cell of the deadline that the zone of the copy answers by, and its stamp, before
        // any set takes the zone, so the set and the book share them.
        let cell = CopyDeadline::new(deadline);
        let mut held = HeldCopy {
            copy: Arc::new(copy.with_deadline(&cell).with_stamp(&stamp)),
            digest,
            deadline: cell,
            stamp,
            start,
            key,
        };
        // A copy whose rekey left its mark proves nothing under its key: a crash came after the
        // load marked the apex and before the batch of its row, so the copy on the disk can be the
        // new one, behind its row or at its serial with other records. The book holds it with no
        // key, whatever the start does with it, and the next whole copy under the key in force is
        // a rekey again. A copy with no mark keeps its key, also behind a row that a raise or a
        // restore moved ahead.
        if self.rekey_pending_at(held.copy.zone().apex()) {
            held.key = None;
        }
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
            match secondary {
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
    ) -> Result<SecondaryZone, String> {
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

/// The hooks of the tests of the start: a read of a copy that panics, on whatever thread reads it,
/// and the count of workers. The threads of a start are its own, so the hook of a panic is keyed by
/// the state root of the test.
#[cfg(test)]
pub(in crate::command) mod hooks_of_the_start {
    use std::path::{Path, PathBuf};
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::time::Duration;

    /// The state roots whose next read of a copy panics.
    static PANICS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// The state roots whose calling thread holds its first read until a spawned thread verified
    /// a saved copy, each with whether one did.
    static HOLDS: Mutex<Vec<(PathBuf, bool)>> = Mutex::new(Vec::new());

    /// Told each time a spawned thread verifies a copy under a state root of [`HOLDS`].
    static TAKEN: Condvar = Condvar::new();

    thread_local! {
        /// The workers of the starts of this thread, in place of the parallelism of the system.
        static WORKERS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    }

    /// Make the starts of this thread spread their copies over `workers`, or over the parallelism
    /// of the system where `None`.
    pub(in crate::command) fn set_workers(workers: Option<usize>) {
        WORKERS.with(|cell| cell.set(workers));
    }

    /// The workers that a test set for the starts of this thread.
    pub(super) fn workers() -> Option<usize> {
        WORKERS.with(std::cell::Cell::get)
    }

    /// Make the next read of a copy under `state_root` panic, on whatever thread reads it.
    pub(in crate::command) fn panic_next_read(state_root: &Path) {
        PANICS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(state_root.to_owned());
    }

    /// Make the calling thread of the next start under `state_root` hold its first read until a
    /// spawned thread verified a saved copy, so that a verification runs on a spawned thread for
    /// certain.
    pub(in crate::command) fn hold_the_caller_until_a_spawn_verifies(state_root: &Path) {
        HOLDS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((state_root.to_owned(), false));
    }

    /// A read of a copy under `state_root` comes next. It panics where a test asked for it. Where
    /// a test asked for a hold, the calling thread waits once, for 20 seconds at most, until a
    /// spawned thread verified a copy.
    pub(super) fn at_read(state_root: &Path) {
        let mut panics = PANICS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = panics.iter().position(|root| root == state_root) {
            panics.remove(at);
            drop(panics);
            panic!("a test makes the read of a copy at the start panic");
        }
        drop(panics);
        if spawned() {
            return;
        }
        let holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
        if !holds.iter().any(|(root, _)| root == state_root) {
            return;
        }
        let (mut holds, waited) = TAKEN
            .wait_timeout_while(holds, Duration::from_secs(20), |holds| {
                !holds.iter().any(|(root, done)| root == state_root && *done)
            })
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = holds.iter().position(|(root, _)| root == state_root) {
            holds.remove(at);
        }
        drop(holds);
        assert!(!waited.timed_out(), "no spawned thread verified a copy");
    }

    /// A thread of the start verified a copy under `state_root`. A spawned thread tells a calling
    /// thread that holds for it.
    pub(super) fn at_verified(state_root: &Path) {
        if !spawned() {
            return;
        }
        let mut holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = holds.iter().position(|(root, _)| root == state_root) {
            holds[at].1 = true;
            TAKEN.notify_all();
        }
    }

    /// Whether this thread is one that a start spawned.
    fn spawned() -> bool {
        std::thread::current().name() == Some(super::workers::THREAD)
    }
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
    Files(settings::error::ConfigError),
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
                let zones = config_root.join(crate::ZONES_DIR);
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
        settings::cross_file::check_zones(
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

/// Whether `error` holds the files of a secondary back until a person acts: a mount at the
/// directory of the zone, or a system with no `openat2` where a file must go. Those log at error.
fn held_back(error: &PlaceError) -> bool {
    matches!(error, PlaceError::MountPoint(_) | PlaceError::NoBeneath(_))
}
