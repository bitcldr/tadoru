//! Whether the looks saw for long enough that no server of the parent shows a DS record, so a name
//! can leave the signed state with no person.
//!
//! The wait is the row of the kind `unsigned`. The looks alone write it, and each DS that shows again
//! starts it again. It is judged on the rows of the store, under the lock of the applier, which each
//! write of a look takes too, so no row changes between this and the decision. A look can only say in
//! memory that such a write comes, and that stops the name too.
//!
//! All that the row has to be is asked here: of the last restore, of the key file that signed last and
//! is still in place, whole for the length that the largest DS TTL asks, a clock that lets a wait end,
//! and a last look that showed no DS record and is as young as a step of a rollover asks. A refusal
//! asks for a look at the zone now. The command that ends the signing asks the marks, the age of the
//! look and the clock again where it writes its decision.
//!
//! No look asks the parent of a name that a `[[forward]]` or a stub covers, so no wait counts for
//! such a name, by the configuration that runs or by the one that the command brings.
//!
//! A name of local use with no route over its parent has no DS record that a look can see, so no wait
//! runs for it. A person says in the command that ends its signing what this server cannot see.

use std::time::Duration;

use dns_proto::Name;
use signer::{KeyFileId, Lengths};
use state::{Permission, PermissionEvidence, SigningWait, WaitKind};
use tadoru_core::UnixSeconds;
use tadoru_core::local_use::is_local_use;
use zone::ZoneId;
use zone_store::zone_clock::{Ask, WaitLook};

use super::leave::Leaving;
use super::renew::End;
use super::rollover::is_fresh;
use super::rollover::seen::HeldMarks;
use crate::command::witness::apex_key;
use crate::command::{CommandError, Locked};
use settings::Snapshot;

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
mod tests;

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

/// What a person says that this server cannot see of a name with no parent zone.
const NO_PARENT: &str = "no parent zone has a DS record of this zone, and no resolver has its key \
                         as a trust anchor";

/// The confirmation of [`NO_PARENT`] in the command that ends the signing of a name of local use. It
/// is of one zone and of the key file that was in place for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NoParentSaid {
    pub apex: Name<'static>,
    pub key: KeyFileId,
}

/// What the looks do with a name, by the routes of a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LookRoute {
    /// They ask the parent in the public tree.
    Ask,
    /// A `[[forward]]` or a stub covers the name or its parent, so they ask nobody.
    Routed,
    /// A name of local use with no route over its parent, which has no parent to ask.
    LocalUse,
}

impl LookRoute {
    /// The same rule as a look has, on the routes of `served`.
    pub(super) fn of(served: &Snapshot, apex: &Name<'_>) -> Self {
        let routed = |name: &Name<'_>| {
            let mut forwards = served.server.forwards().iter();
            forwards.any(|forward| name.is_subdomain_of(forward.suffix()))
                || served.stubs.covering(name).is_some()
        };
        if apex.parent().is_some_and(|parent| routed(&parent)) {
            return Self::Routed;
        }
        match (is_local_use(apex), routed(apex)) {
            (true, _) => Self::LocalUse,
            (false, true) => Self::Routed,
            (false, false) => Self::Ask,
        }
    }
}

/// What a permission of this module rests on, which the decision that uses it asks again.
#[derive(Debug, Clone)]
pub(super) enum Judged {
    /// The wait of the looks, which this row holds.
    Waited(Box<SigningWait>),
    /// The confirmation of a person, for a name that no look asks about.
    Said,
}

impl Judged {
    /// The row of the wait, where one is what was judged.
    pub(super) fn wait(&self) -> Option<&SigningWait> {
        match self {
            Self::Waited(wait) => Some(wait),
            Self::Said => None,
        }
    }

    /// Whether the routes of `served` still let this end the signing of `apex`.
    pub(super) fn has_route(&self, served: &Snapshot, apex: &Name<'_>) -> bool {
        let needed = match self {
            Self::Waited(_) => LookRoute::Ask,
            Self::Said => LookRoute::LocalUse,
        };
        LookRoute::of(served, apex) == needed
    }
}

/// How far a wait of the looks is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WaitTimes {
    pub proved: Duration,
    pub needed: Duration,
}

/// Why the looks do not yet permit a name to leave the signed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotYet {
    /// No wait of this signing stands, so no look saw yet that the DS is gone.
    NotSeen,
    /// The wait runs, and this much of it is left.
    Runs(Duration),
    /// The wait is not whole, and the last look did not show that no DS is there, so no time counts
    /// now. This much is left.
    Stands(Duration),
    /// A `[[forward]]` or a stub covers the name or its parent, so no look asks the parent.
    Routed,
    /// The wait is whole, and the last look did not show that no DS is there.
    NotLast,
    /// The wait is whole, and the last look is too old, or of another boot.
    Old,
    /// A look saw a DS again, and the wait has not begun again on the disk yet.
    SeenAgain,
    /// The wait is whole, and the clock of the server lets no wait end now.
    Clock,
    /// The store of the facts of the signing gives nothing now.
    NotRead,
    /// A name of local use, and the command has no confirmation of this zone and its key file.
    Unconfirmed,
}

/// Why no end of signing rests on a judged wait any more, with the first zone that it is about.
pub(super) enum NotStanding {
    /// The clock of the server lets no wait end now, so no look helps.
    Clock(ZoneId),
    /// A look says that the wait does not stand.
    Wait(ZoneId),
}

impl NotYet {
    /// What a refusal says to the person, as whole sentences.
    pub(super) fn says(self) -> String {
        const REMOVE: &str = "Remove each DS record of the zone at its parent";
        const AGAIN: &str = "The server looks at the parent again now, so send the change again in about 10 minutes";
        match self {
            Self::NotSeen => format!(
                "{REMOVE}. A look then sees that no DS is there, and the end of signing is allowed \
                 after a wait of at least 7 days. The server looks at the parent again now"
            ),
            Self::Runs(left) => format!(
                "The server saw no DS record at the parent, and the wait for it has {} left. Send \
                 the change again after that",
                words(left)
            ),
            Self::Stands(left) => format!(
                "The last look at the parent did not show that no DS record is there, and no time \
                 counts until one does. The wait for the DS record has {} left. {REMOVE}, make sure \
                 that each server of the parent answers, and send the change again after the wait",
                words(left)
            ),
            Self::Routed => String::from(
                "A [[forward]] or a stub covers the zone or its parent, so no look asks the parent, \
                 and no wait for the DS record runs",
            ),
            Self::NotLast => format!(
                "The last look at the parent did not show that no DS record is there. {AGAIN}"
            ),
            Self::Old => format!("The last look at the parent is more than 1 hour old. {AGAIN}"),
            Self::SeenAgain => format!(
                "A look saw a DS record at the parent again, so the wait begins again. {REMOVE}"
            ),
            Self::Clock => String::from(
                "The wait for the DS record is over, and the clock of this server lets no wait end \
                 now. Look at the health of the clock, and send the change again",
            ),
            Self::NotRead => String::from(
                "The server cannot read the facts of the signing now. Send the change again later",
            ),
            Self::Unconfirmed => format!(
                "The zone is a name of local use, so the server can see no parent of it. The end \
                 of signing needs a person to confirm that {NO_PARENT}, and this version takes no \
                 such confirmation in a change"
            ),
        }
    }
}

/// `left` in days and hours, the hours rounded up.
fn words(left: Duration) -> String {
    let hours = left.as_secs().div_ceil(HOUR).max(1);
    let (days, hours) = (hours / (DAY / HOUR), hours % (DAY / HOUR));
    let count = |number: u64, unit: &str| {
        let many = if number == 1 { "" } else { "s" };
        format!("{number} {unit}{many}")
    };
    match (days, hours) {
        (0, hours) => count(hours, "hour"),
        (days, 0) => count(days, "day"),
        (days, hours) => format!("{} and {}", count(days, "day"), count(hours, "hour")),
    }
}

impl Locked<'_> {
    /// The permission for the signed name `apex` of the zone `id` to leave the signed state with no
    /// override: that of the looks, or that of `said` for a name of local use. It comes with the key
    /// file that was judged, which the write has to find in place.
    ///
    /// # Errors
    ///
    /// [`NotYet`] with what is missing.
    pub(super) fn ds_gone(
        &self,
        id: &ZoneId,
        apex: &Name<'_>,
        said: Option<&NoParentSaid>,
    ) -> Result<(Permission, KeyFileId, Judged), NotYet> {
        let judged = self.ds_judged(id, apex, said, &mut None);
        let judged = judged.and_then(|(text, key, judged)| {
            let failed = match judged {
                Judged::Said => NotYet::NotRead,
                Judged::Waited(_) => NotYet::Clock,
            };
            let shown = self.shown_now(text).ok_or(failed)?;
            Ok((shown, key, judged))
        });
        // A look can show what is missing, or show it sooner than at its own time. No look helps a
        // name that none asks about.
        if !matches!(
            judged,
            Ok(_) | Err(NotYet::Clock | NotYet::NotRead | NotYet::Routed | NotYet::Unconfirmed)
        ) {
            self.renewal_marks.asked.ask(id);
        }
        judged
    }

    /// What [`Self::ds_gone`] judges, with no permission and no ask for a look, so a read can ask it.
    /// It gives the words of the evidence in place of the permission. `times` gets how far the wait of
    /// the looks is, where a row of this signing says it.
    fn ds_judged(
        &self,
        id: &ZoneId,
        apex: &Name<'_>,
        said: Option<&NoParentSaid>,
        times: &mut Option<WaitTimes>,
    ) -> Result<(String, KeyFileId, Judged), NotYet> {
        let served = self.live.as_ref().map(|live| live.snapshot());
        let served = served.ok_or(NotYet::NotRead)?;
        let route = LookRoute::of(&served, apex);
        if route == LookRoute::Routed {
            return Err(NotYet::Routed);
        }
        let files = self.key_files.as_ref().and_then(|open| open().ok());
        let current = files.and_then(|files| files.current(id).ok().flatten());
        if route == LookRoute::LocalUse {
            let is_of_this = |said: &&NoParentSaid| {
                apex_key(&said.apex) == apex_key(apex) && current == Some(said.key)
            };
            let key = said.filter(is_of_this).ok_or(NotYet::Unconfirmed)?.key;
            let text = format!("a person confirmed that {NO_PARENT}");
            return Ok((text, key, Judged::Said));
        }
        let (text, wait) = self.ds_waited(apex, current, times)?;
        let key = current.ok_or(NotYet::NotSeen)?;
        Ok((text, key, Judged::Waited(Box::new(wait))))
    }

    /// Where a change that ends the signing of the zone `id` at `apex` stands now, judged as that
    /// change is. It changes nothing and asks for no look.
    pub(super) fn stop_wait(
        &self,
        id: &ZoneId,
        apex: &Name<'_>,
    ) -> (Result<(), NotYet>, Option<WaitTimes>) {
        let mut times = None;
        let judged = self.ds_judged(id, apex, None, &mut times);
        (judged.map(drop), times)
    }

    /// The words of the evidence and the row of the wait of the looks, where the zone `id` has the
    /// key file `current`.
    fn ds_waited(
        &self,
        apex: &Name<'_>,
        current: Option<KeyFileId>,
        times: &mut Option<WaitTimes>,
    ) -> Result<(String, SigningWait), NotYet> {
        let apex = apex_key(apex);
        let rows = {
            let held = self.witness_lock();
            let held = held.as_ref().filter(|held| !held.is_behind());
            let held = held.ok_or(NotYet::NotRead)?;
            let rows = held.on_signing(None, |store, _| store.read_all());
            rows.map_err(|_| NotYet::NotRead)?.signing
        };
        if rows.lost.is_some() {
            return Err(NotYet::NotRead);
        }
        let served = rows.served_signed.iter().find(|row| row.apex == apex);
        let key = served.and_then(|row| row.key).ok_or(NotYet::NotSeen)?;
        if current.map(|current| *current.octets()) != Some(key) {
            return Err(NotYet::NotSeen);
        }
        let is_of_this_signing = |wait: &&SigningWait| {
            wait.apex == apex
                && wait.kind == WaitKind::Unsigned
                && wait.goal == 0
                && wait.restore == rows.last_restore
                && wait.key_identity == Some(key)
        };
        let wait = rows.waits.iter().find(is_of_this_signing);
        let wait = wait.ok_or(NotYet::NotSeen)?;
        if self.renewal_marks.old_seen.stops(wait) {
            return Err(NotYet::SeenAgain);
        }
        // The row can lack what the last look found, so a whole wait in it ends nothing.
        let is_unsure = self.renewal_marks.old_seen.is_unsure(wait);
        let parent = rows.parents.iter().find(|row| row.apex == apex);
        let ttl = parent.map(|row| row.ds_ttl).unwrap_or_default();
        // A larger TTL can have come since the row got its length.
        let needed = Duration::from_millis(wait.needed_ms)
            .max(Lengths::default().ds_after(ttl.largest, ttl.is_unknown || ttl.largest.is_none()));
        let proved = Duration::from_millis(wait.proved_ms);
        *times = Some(WaitTimes {
            proved: proved.min(needed),
            needed,
        });
        if proved < needed {
            let left = needed - proved;
            return Err(match is_unsure || wait.boot_id == [0; 16] {
                true => NotYet::Stands(left),
                false => NotYet::Runs(left),
            });
        }
        // A look that says nothing keeps the time and takes away its boot.
        if is_unsure || wait.boot_id == [0; 16] {
            return Err(NotYet::NotLast);
        }
        let clock = self.signing_clock.get().ok_or(NotYet::Clock)?;
        let is_free = clock.with_signing_time(Ask::default(), |moment| moment.wait.end().is_ok());
        if !is_free.unwrap_or(false) {
            return Err(NotYet::Clock);
        }
        if !is_fresh(clock.age_of_row(wait.boot_id, wait.boot_ms)) {
            return Err(NotYet::Old);
        }
        let text = format!(
            "no server of the parent showed a DS record for {} days",
            proved.as_secs() / DAY
        );
        Ok((text, wait.clone()))
    }

    /// The marks, held for the decision that rests on `waits`, where the clock at `now` lets a wait
    /// end and no look says that one of them does not stand. The caller keeps them until the decision
    /// is written or refused, and asks [`Self::is_taken_back`] and the age of each look in the
    /// transaction of the write.
    ///
    /// # Errors
    ///
    /// [`NotStanding`].
    pub(super) fn still_gone<'m>(
        &'m self,
        waits: &[(&ZoneId, &SigningWait)],
        now: &WaitLook,
    ) -> Result<HeldMarks<'m>, NotStanding> {
        if let Some(&(id, _)) = waits.first().filter(|_| now.end().is_err()) {
            return Err(NotStanding::Clock(id.clone()));
        }
        let marks = self.renewal_marks.old_seen.hold();
        let taken = (waits.iter()).find(|(_, wait)| self.is_taken_back(&marks, wait));
        match taken {
            None => Ok(marks),
            Some(&(id, _)) => Err(NotStanding::Wait(id.clone())),
        }
    }

    /// Whether a look says that `wait` does not stand. A look says it with no wait for `marks`, so
    /// the transaction of a write asks this again.
    pub(super) fn is_taken_back(&self, marks: &HeldMarks<'_>, wait: &SigningWait) -> bool {
        marks.stop(wait) || self.renewal_marks.old_seen.is_unsure(wait)
    }

    /// Refuse a change that ends a signing by what the looks judged, where the routes of
    /// `proposed`, the configuration that the change brings, say nothing of the parent of the name
    /// any more.
    ///
    /// # Errors
    ///
    /// The first such zone.
    pub(in crate::command) fn refuse_routed_leave(
        &self,
        leaves: &[Leaving<'_>],
        proposed: &Snapshot,
    ) -> Result<(), CommandError> {
        let is_routed = |leaving: &&Leaving<'_>| {
            let judged = leaving.judged();
            judged.is_some_and(|judged| !judged.has_route(proposed, leaving.apex()))
        };
        match leaves.iter().find(is_routed) {
            None => Ok(()),
            Some(leaving) => {
                let why = "after this change a [[forward]] or a stub covers the zone or its \
                           parent, so what the looks saw does not permit the end of its signing. \
                           First end the signing, and then add the route";
                Err(self.unsigned(leaving.id(), End::Waits(String::from(why))))
            }
        }
    }

    /// The permission of `text`, at the wall time of the server now.
    fn shown_now(&self, text: String) -> Option<Permission> {
        let clock = self.signing_clock.get()?;
        let wall = clock.with_limit_and_wall(|_, wall| wall);
        let at = UnixSeconds::of(wall.ok()?);
        Some(Permission::shown(PermissionEvidence { text, at }))
    }
}
