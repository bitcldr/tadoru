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
//! asks for a look at the zone now.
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
use zone_store::zone_clock::{Ask, Evidence, Looked, StoredWait, Wait, WaitLook};

use super::rollover::is_fresh;
use crate::command::Locked;
use crate::command::witness::apex_key;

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

/// Why the looks do not yet permit a name to leave the signed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotYet {
    /// No wait of this signing stands, so no look saw yet that the DS is gone.
    NotSeen,
    /// The wait runs, and this much of it is left.
    Runs(Duration),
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
                 of signing needs a confirmation in the same command: {NO_PARENT}. Make sure that \
                 this is true, and send the change again with the confirmation"
            ),
        }
    }
}

/// The time since the last look that wrote `wait`, `None` where that look was in another boot.
fn age_of_last_look(wait: &SigningWait, now: &WaitLook) -> Option<Duration> {
    let row = StoredWait {
        proved_ms: wait.proved_ms,
        restore_id: wait.restore.map(state::RestoreId::octets),
        boot_id: wait.boot_id,
        boot_ms: wait.boot_ms,
    };
    // A look on a copy of the wait counts the time since the last one, and writes nothing.
    let mut copy = Wait::from_stored(&row).ok()?;
    match copy.look(row.restore_id, now, Evidence::Confirms) {
        Looked::Counted(age) => Some(age),
        _ => None,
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
    ) -> Result<(Permission, KeyFileId), NotYet> {
        let files = self.key_files.as_ref().and_then(|open| open().ok());
        let current = files.and_then(|files| files.current(id).ok().flatten());
        if self.has_no_parent_to_ask(apex) {
            let is_of_this = |said: &&NoParentSaid| {
                apex_key(&said.apex) == apex_key(apex) && current == Some(said.key)
            };
            let key = said.filter(is_of_this).ok_or(NotYet::Unconfirmed)?.key;
            let text = format!("a person confirmed that {NO_PARENT}");
            let shown = self.shown_now(text).ok_or(NotYet::NotRead)?;
            return Ok((shown, key));
        }
        let judged = self.ds_waited(apex, current);
        let judged = judged.and_then(|shown| Ok((shown, current.ok_or(NotYet::NotSeen)?)));
        // A look can show what is missing, or show it sooner than at its own time.
        if !matches!(judged, Ok(_) | Err(NotYet::Clock | NotYet::NotRead)) {
            self.renewal_marks.asked.ask(id);
        }
        judged
    }

    /// The permission of the wait of the looks, where the zone `id` has the key file `current`.
    fn ds_waited(&self, apex: &Name<'_>, current: Option<KeyFileId>) -> Result<Permission, NotYet> {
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
        let parent = rows.parents.iter().find(|row| row.apex == apex);
        let ttl = parent.map(|row| row.ds_ttl).unwrap_or_default();
        // A larger TTL can have come since the row got its length.
        let needed = Duration::from_millis(wait.needed_ms)
            .max(Lengths::default().ds_after(ttl.largest, ttl.is_unknown || ttl.largest.is_none()));
        let proved = Duration::from_millis(wait.proved_ms);
        if proved < needed {
            return Err(NotYet::Runs(needed - proved));
        }
        // A look that says nothing keeps the time and takes away its boot.
        if wait.boot_id == [0; 16] {
            return Err(NotYet::NotLast);
        }
        let clock = self.signing_clock.get().ok_or(NotYet::Clock)?;
        let now = clock.with_signing_time(Ask::default(), |moment| moment.wait);
        let now = now.ok().filter(|now| now.end().is_ok());
        let now = now.ok_or(NotYet::Clock)?;
        if !is_fresh(age_of_last_look(wait, &now)) {
            return Err(NotYet::Old);
        }
        let text = format!(
            "no server of the parent showed a DS record for {} days",
            proved.as_secs() / DAY
        );
        self.shown_now(text).ok_or(NotYet::Clock)
    }

    /// Whether `apex` is a name of local use and the served configuration has no `[[forward]]` and
    /// no stub over its parent, so that no look asks about it and no route says who holds the zone
    /// above.
    pub(super) fn has_no_parent_to_ask(&self, apex: &Name<'_>) -> bool {
        let Some(served) = self.live.as_ref().map(|live| live.snapshot()) else {
            return false;
        };
        let routed = apex.parent().is_some_and(|parent| {
            let mut forwards = served.server.forwards().iter();
            forwards.any(|forward| parent.is_subdomain_of(forward.suffix()))
                || served.stubs.covering(&parent).is_some()
        });
        is_local_use(apex) && !routed
    }

    /// The permission of `text`, at the wall time of the server now.
    fn shown_now(&self, text: String) -> Option<Permission> {
        let clock = self.signing_clock.get()?;
        let wall = clock.with_limit_and_wall(|_, wall| wall);
        let at = UnixSeconds::of(wall.ok()?);
        Some(Permission::shown(PermissionEvidence { text, at }))
    }
}
