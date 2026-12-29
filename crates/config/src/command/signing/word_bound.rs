//! How many words about the signing of one zone an account can say in a day: the choices and statements about a
//! rollover, and apart from them the choices about a hold and the end of a signing.

use std::num::NonZeroU32;

use dns_proto::Name;
use state::{NewOverride, OverrideWay, StoreError};
use tadoru_core::UnixSeconds;
use tadoru_core::rights::Authority;

use super::preview::OverrideError;
use crate::command::witness::{apex_key, utc_text};
use crate::command::{By, ConfigManager, Locked};

/// How many words of one kind about one zone one account can say in [`A_DAY`]. A word that changes nothing
/// counts too, because the audit keeps a row of each one and no prune takes it. A refusal has no row, and a
/// repeat of a command has no second one. The host of the server and the server itself have no bound.
const MOST_WORDS: NonZeroU32 = NonZeroU32::new(200).unwrap();

/// The seconds of a day.
const A_DAY: u32 = 24 * 60 * 60;

/// The refusal of one more word about `what`, where `command` is the way out.
pub(super) fn says_too_many(what: &str, next: UnixSeconds, command: &str) -> String {
    format!(
        "you made {MOST_WORDS} {what} in the last 24 hours, and the audit keeps each one. The next one is \
         possible from {} on. The command `tadoru zone signing {command}` on the host of the server has no \
         such limit",
        utc_text(next.value())
    )
}

/// [`says_too_many`] for a choice about the hold or the end of the signing of `apex`.
pub(super) fn says_too_many_ends(apex: &Name<'_>, next: UnixSeconds, command: &str) -> String {
    let what = format!("choices about the hold and the end of the signing of {apex}");
    says_too_many(&what, next, command)
}

fn has_a_bound(authority: &Authority) -> bool {
    match authority {
        Authority::Account { .. } => true,
        Authority::Socket | Authority::Server => false,
    }
}

impl Locked<'_> {
    /// [`Locked::record_release`] on the word of `authority`. Where that is an account at its bound, it
    /// writes nothing and gives the time from which the next word has a place.
    pub(super) fn record_word(
        &self,
        row: &NewOverride<'_>,
        authority: &Authority,
        now: UnixSeconds,
    ) -> Result<Option<UnixSeconds>, OverrideError> {
        if !has_a_bound(authority) {
            return self.record_release(row, now).map(|()| None);
        }
        let recorded = self.control.record_bounded(row, now, (MOST_WORDS, A_DAY));
        self.recorded(row, recorded, now)
    }
}

impl ConfigManager {
    /// The time from which `by` can say again that the old DS records of `apex` are gone, or `None` for now.
    /// The caller holds the lock of the applier until the row of that word is written.
    pub(super) fn next_resume(
        &self,
        by: &By,
        apex: &Name<'_>,
    ) -> Result<Option<UnixSeconds>, StoreError> {
        if !has_a_bound(&by.1) {
            return Ok(None);
        }
        let (now, apex) = (UnixSeconds::new(self.wall_now()), apex_key(apex));
        let asks = (&*apex, by.2.id(), OverrideWay::Resume);
        self.control.next_override(asks, now, (MOST_WORDS, A_DAY))
    }
}

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
pub(in crate::command) mod tests {
    use state::OverrideEnd;
    use tadoru_core::{Acting, CommandId};

    use super::*;

    /// How long ago [`says`] writes its rows.
    pub(in crate::command) const AGO: i64 = 60;

    /// Give the audit `count` words of `actor` of the way `asked` about `apex`, from [`AGO`] before now, which
    /// changed nothing.
    pub(in crate::command) fn says(
        manager: &ConfigManager,
        (apex, actor, asked): (&Name<'_>, &str, OverrideWay),
        count: usize,
    ) {
        let (apex, at) = (apex_key(apex), UnixSeconds::new(manager.wall_now() - AGO));
        for _ in 0..count {
            let audit: [u8; 16] = rand::random();
            let command = format!("said-{:032x}", u128::from_be_bytes(audit));
            let row = NewOverride {
                audit,
                command: &CommandId::new(command).unwrap(),
                apex: &apex,
                asked,
                actor,
                by: &Acting::server(),
                shown: "",
                said: "",
            };
            manager
                .control
                .end_override(&row, OverrideEnd::Failed("no"), at)
                .unwrap();
        }
    }

    /// The words of a refusal name the bound, the time from which the next word has a place, and the command on
    /// the host.
    pub(in crate::command) fn is_refused(
        manager: &ConfigManager,
        next: UnixSeconds,
        words: &str,
        command: &str,
    ) {
        // The clock can go on between the rows and this look.
        let since = manager.wall_now() - AGO + i64::from(A_DAY) - next.value();
        assert!((0..60).contains(&since), "{since}: {words}");
        let command = format!("`tadoru zone signing {command}` on the host");
        for part in ["200", &utc_text(next.value()), &command] {
            assert!(words.contains(part), "{words}");
        }
    }
}
