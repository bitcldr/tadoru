//! The book of the zones: the state of the journals of the zones that a writer changes with the
//! gate of the applier held.

use std::sync::{Arc, Mutex};

use crate::command::{record_times, view};

/// The state of the journals of the zones behind the gate of the applier, which only a turn of the
/// held gate reaches. The heads, the zones at their files, the results owed, the freeze of each
/// zone, the published view, the logs of the watcher, the checkpoints and the prunes stay on the
/// manager: a reader or a writer reaches each of them with no gate.
#[derive(Default)]
pub(in crate::command) struct ZoneBook {
    /// The zones that the replay of the start stopped, with the reason, which every generation of
    /// this process keeps stopped (`command/journal/updates.rs`).
    pub(in crate::command) stopped: Mutex<std::collections::HashMap<zone::ZoneId, Arc<str>>>,
    /// The zones of [`ZoneBook::stopped`] that this process stopped because their journal
    /// differs from what it wrote, with the reason. Each generation that changes and
    /// marks one is refused with that reason, and each goes with its stop.
    pub(in crate::command) differing: Mutex<std::collections::HashMap<zone::ZoneId, Arc<str>>>,
    /// The zones that the recovery of the start stopped, and whether it stopped every zone, which
    /// the replay of the start and every generation keep ([`crate::command::journal::record_recovery::StartStops`]).
    pub(in crate::command) start_stops: Mutex<crate::command::journal::record_recovery::StartStops>,
    /// The view that a writer under the lock built last, published or not, so the next build of
    /// the same state takes it up rather than build it again (`command/view.rs`).
    view_prepared: arc_swap::ArcSwapOption<view::ZoneView>,
    /// The store of the times of the records, what this process knows of each zone, and the queue
    /// of the lock that runs (`command/record_times.rs`). Counted, so each change builds a new
    /// view.
    pub(in crate::command) times: view::Counted<record_times::TimesState>,
    /// Why the last append of a thaw failed, by its zone, for the answer of the thaw that made it
    /// (`command/zone_files/thaw.rs`). The hold of the thaw comes from the journal, not from this.
    thaw_problem: Mutex<Option<(zone::ZoneId, String)>>,
}

impl ZoneBook {
    /// Forget the prepared view, so no later writer takes it up.
    pub(in crate::command) fn forget_prepared(&self) {
        self.view_prepared.store(None);
    }

    /// The view that a writer built last and did not publish, if any.
    pub(in crate::command) fn prepared(&self) -> Option<Arc<view::ZoneView>> {
        self.view_prepared.load_full()
    }

    /// Keep `view` as the one that the next build of the same state takes up.
    pub(in crate::command) fn prepare(&self, view: Arc<view::ZoneView>) {
        self.view_prepared.store(Some(view));
    }

    /// Keep `problem` as why the last append of a thaw of `zone` failed, in place of an earlier one.
    pub(in crate::command) fn note_thaw_problem(&self, zone: &zone::ZoneId, problem: &str) {
        *self
            .thaw_problem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((zone.clone(), problem.to_owned()));
    }

    /// Take the problem of the last thaw, whichever zone it was for, and give it where it is the
    /// problem of `zone`: the note goes either way, so a later thaw never reads an old one.
    pub(in crate::command) fn take_thaw_problem(&self, zone: &zone::ZoneId) -> Option<String> {
        self.thaw_problem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .filter(|(failed, _)| failed == zone)
            .map(|(_, problem)| problem)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::ZoneBook;

    fn id(text: &str) -> zone::ZoneId {
        zone::ZoneId::new(text).expect("a zone id")
    }

    #[test]
    fn a_thaw_problem_is_given_to_its_zone_once() {
        let book = ZoneBook::default();
        book.note_thaw_problem(&id("a-test"), "the disk is full");
        assert_eq!(
            book.take_thaw_problem(&id("a-test")).as_deref(),
            Some("the disk is full")
        );
        assert_eq!(book.take_thaw_problem(&id("a-test")), None);
    }

    #[test]
    fn a_take_for_another_zone_gives_none_and_takes_the_note() {
        let book = ZoneBook::default();
        book.note_thaw_problem(&id("a-test"), "the disk is full");
        assert_eq!(book.take_thaw_problem(&id("b-test")), None);
        // The note goes with that take, as it did before the book held it, so a later thaw of
        // the first zone reads no old problem.
        assert_eq!(book.take_thaw_problem(&id("a-test")), None);
    }

    #[test]
    fn a_later_note_replaces_the_earlier_one() {
        let book = ZoneBook::default();
        book.note_thaw_problem(&id("a-test"), "first");
        book.note_thaw_problem(&id("b-test"), "second");
        assert_eq!(book.take_thaw_problem(&id("a-test")), None);
    }
}
