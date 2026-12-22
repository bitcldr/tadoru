//! The times of the records in the book of the zones: the store, what this process knows of each
//! zone, and the queue of the lock of the applier that runs. Each method takes the lock of the
//! times, which counts a change only where the value is borrowed mutably, as before the state
//! moved here, and no guard leaves the book.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use state::record_times::RecordTimes;

use super::ZoneBook;
use crate::command::record_times::{Decided, Known, KnownTimes, Mode, Pending, warn_unrepaired};
use crate::command::view::{CountedGuard, ZoneView};

/// The state of the times of this process: the store, what is known of each zone, and the queue
/// of the lock that runs.
#[derive(Debug, Default)]
pub(in crate::command) struct TimesState {
    pub(in crate::command) mode: Mode,
    pub(in crate::command) zones: BTreeMap<zone::ZoneId, Known>,
    pub(in crate::command) pending: Vec<Pending>,
    /// How many times the maps that a view shows changed. A view counts this, and not each queue,
    /// so a change builds the view once.
    pub(in crate::command) maps_changed: u64,
}

impl TimesState {
    /// The rows of each zone with known times, for a view.
    fn maps(&self) -> BTreeMap<zone::ZoneId, Arc<KnownTimes>> {
        self.zones
            .iter()
            .filter_map(|(id, known)| match known {
                Known::Rows(times) => Some((id.clone(), Arc::clone(times))),
                Known::Unrepaired => None,
            })
            .collect()
    }

    /// Stop the times of the process: a writer panicked under the lock, so what it changed is not
    /// known, and a zone that it made is in no map yet. Nothing is written from now on, and no
    /// record shows a time.
    fn stop(&mut self) {
        self.mode = Mode::Unavailable;
        self.zones.clear();
        self.pending.clear();
        self.maps_changed += 1;
    }
}

/// What a drain takes from the times before it writes: the store, whether anything is queued, and
/// the zones that are known.
pub(in crate::command) struct ToDrain {
    pub(in crate::command) store: Arc<RecordTimes>,
    pub(in crate::command) queued: bool,
    pub(in crate::command) known: BTreeMap<zone::ZoneId, Known>,
}

impl ZoneBook {
    fn times_lock(&self) -> CountedGuard<'_, TimesState> {
        self.times.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue `pending`, where the store is ready. Under the lock of the applier, right after the
    /// commit marker of the change.
    pub(in crate::command) fn times_queue(&self, pending: Pending) {
        let mut times = self.times_lock();
        if let Mode::Ready(_) = times.mode {
            times.pending.push(pending);
        }
    }

    /// Whether the store is ready, so that a writer queues.
    pub(in crate::command) fn times_ready(&self) -> bool {
        matches!(self.times_lock().mode, Mode::Ready(_))
    }

    /// Stop the times of the process: a writer panicked under the lock of the applier, before or
    /// after the commit of its change, so what it changed is not known.
    pub(in crate::command) fn times_after_panic(&self) {
        let mut times = self.times_lock();
        if let Mode::Ready(_) = times.mode {
            times.stop();
            tracing::error!(
                "a writer of the configuration failed, so no record shows a change time in this \
                 process. The zones answer as before"
            );
        }
    }

    /// What a drain starts from, or `None` where the store is not ready or there is nothing known
    /// and nothing queued. Reads only, so it counts no change.
    pub(in crate::command) fn times_to_drain(&self) -> Option<ToDrain> {
        let times = self.times_lock();
        let Mode::Ready(store) = &times.mode else {
            return None;
        };
        if times.zones.is_empty() && times.pending.is_empty() {
            return None;
        }
        Some(ToDrain {
            store: Arc::clone(store),
            queued: !times.pending.is_empty(),
            known: times.zones.clone(),
        })
    }

    /// Take the queue, which counts a change: the caller takes it only where it holds something.
    pub(in crate::command) fn times_take_pending(&self) -> Vec<Pending> {
        std::mem::take(&mut self.times_lock().pending)
    }

    /// Stop the times after a drain that panicked, with no log: the caller logs it.
    pub(in crate::command) fn times_stop(&self) {
        self.times_lock().stop();
    }

    /// The maps of the known times, for a view.
    pub(in crate::command) fn times_maps(&self) -> BTreeMap<zone::ZoneId, Arc<KnownTimes>> {
        self.times_lock().maps()
    }

    /// How many times the maps of the times changed, for a view to count.
    pub(in crate::command) fn times_maps_changed(&self) -> u64 {
        self.times_lock().maps_changed
    }

    /// Put what the drain decided in memory: a changed zone takes its new rows, and a zone that
    /// the drain found unrepaired is so from now on, with one warning. The state is borrowed to
    /// change only where something changed, so a drain that decided nothing builds no new view.
    pub(in crate::command) fn times_apply(&self, decided: Vec<(zone::ZoneId, Decided)>) {
        if decided.is_empty() {
            return;
        }
        let mut times = self.times_lock();
        times.maps_changed += 1;
        for (id, decided) in decided {
            let unrepaired = matches!(times.zones.get(&id), Some(Known::Unrepaired));
            match decided {
                Decided::Rows(rows) if !unrepaired => {
                    times.zones.insert(id, Known::Rows(rows));
                }
                Decided::Rows(_) => {}
                Decided::Gone => {
                    times.zones.remove(&id);
                }
                Decided::Unrepaired(cause) => {
                    if !unrepaired {
                        warn_unrepaired(&id, &cause);
                    }
                    times.zones.insert(id, Known::Unrepaired);
                }
            }
        }
    }

    /// The store did not open for a cause outside the file: no zone has a time in this process.
    pub(in crate::command) fn times_unavailable(&self) {
        self.times_lock().mode = Mode::Unavailable;
    }

    /// The start judged the points: the zones take what the judgment gave, the maps count one
    /// change, and the store is ready.
    pub(in crate::command) fn times_open(
        &self,
        judged: BTreeMap<zone::ZoneId, Known>,
        store: Arc<RecordTimes>,
    ) {
        let mut times = self.times_lock();
        times.zones = judged;
        times.maps_changed += 1;
        times.mode = Mode::Ready(store);
    }

    /// A view with the maps of the times, built from `view`, kept for the next publish.
    pub(in crate::command) fn times_prepare(&self, view: &ZoneView) {
        let times = self.times_lock();
        if let Some(after) = view.with_times(times.maps(), times.maps_changed) {
            self.prepare(Arc::new(after));
        }
    }
}

/// The readers of the times that the tests of this crate take.
#[cfg(test)]
pub(in crate::command) mod testing {
    use std::sync::Arc;

    use super::{Known, KnownTimes, Mode, TimesState, ZoneBook};

    /// The mode of the store, told apart without its handle, for a test.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in crate::command) enum ModeSeen {
        Unopened,
        Ready,
        Unavailable,
    }

    impl ZoneBook {
        /// What this process knows of the times of zone `id`: `None` where it does not judge the
        /// zone, `Some(None)` where the zone is unrepaired. For a test.
        pub(in crate::command) fn times_known(
            &self,
            id: &zone::ZoneId,
        ) -> Option<Option<Arc<KnownTimes>>> {
            self.times_lock().zones.get(id).map(|known| match known {
                Known::Rows(rows) => Some(Arc::clone(rows)),
                Known::Unrepaired => None,
            })
        }

        /// The mode of the store, for a test.
        pub(in crate::command) fn times_mode_for_tests(&self) -> ModeSeen {
            match self.times_lock().mode {
                Mode::Unopened => ModeSeen::Unopened,
                Mode::Ready(_) => ModeSeen::Ready,
                Mode::Unavailable => ModeSeen::Unavailable,
            }
        }

        /// How many times a writer took the state of the times to change it, for a test.
        pub(in crate::command) fn times_changes_for_tests(&self) -> u64 {
            self.times.changes()
        }

        /// Run `f` on the state of the times, with its lock held, for a test that seeds or breaks
        /// it.
        pub(in crate::command) fn times_for_tests<R>(
            &self,
            f: impl FnOnce(&mut TimesState) -> R,
        ) -> R {
            f(&mut self.times_lock())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::testing::ModeSeen;
    use super::*;

    fn id(text: &str) -> zone::ZoneId {
        zone::ZoneId::new(text).expect("a zone id")
    }

    /// A book whose store is ready, with no zone known.
    fn ready_book(dir: &tempfile::TempDir) -> ZoneBook {
        let start = state::state_file::open_at_start(dir.path(), &mut |_| {})
            .expect("the state file opens")
            .record_times()
            .expect("a store");
        let book = ZoneBook::default();
        book.times_open(BTreeMap::new(), Arc::new(start.store));
        book
    }

    /// Where the store is not ready, a writer queues nothing, a drain has nothing to take, and a
    /// panic changes nothing. Breaks: queue in any mode; stop in any mode.
    #[test]
    fn an_unopened_store_queues_and_stops_nothing() {
        let book = ZoneBook::default();
        book.times_queue(Pending::Kept(id("a-test")));
        book.times_after_panic();
        assert_eq!(book.times_mode_for_tests(), ModeSeen::Unopened);
        assert!(!book.times_ready());
        assert!(book.times_to_drain().is_none());
        assert_eq!(book.times_changes_for_tests(), 0);
        assert!(book.times_take_pending().is_empty());
    }

    /// A ready store queues in the order of the calls, a drain sees the queue, and taking it
    /// empties it. Breaks: queue in the wrong order; take without clearing.
    #[test]
    fn a_ready_store_queues_in_order_and_gives_the_queue_once() {
        let dir = tempfile::tempdir().unwrap();
        let book = ready_book(&dir);
        assert_eq!(book.times_mode_for_tests(), ModeSeen::Ready);
        book.times_queue(Pending::Kept(id("a-test")));
        book.times_queue(Pending::Deleted(id("b-test")));
        let to_drain = book.times_to_drain().expect("something to drain");
        assert!(to_drain.queued);
        let taken = book.times_take_pending();
        assert!(matches!(
            taken.as_slice(),
            [Pending::Kept(a), Pending::Deleted(b)] if *a == id("a-test") && *b == id("b-test")
        ));
        assert!(book.times_take_pending().is_empty());
    }

    /// A panic stops a ready store: no zone is known, nothing is queued, and the maps count one
    /// change. Breaks: keep the zones; keep the queue.
    #[test]
    fn a_panic_stops_a_ready_store_and_forgets_the_zones() {
        let dir = tempfile::tempdir().unwrap();
        let book = ready_book(&dir);
        book.times_apply(vec![(id("a-test"), Decided::Rows(Arc::default()))]);
        book.times_queue(Pending::Kept(id("a-test")));
        let before = book.times_maps_changed();
        book.times_after_panic();
        assert_eq!(book.times_mode_for_tests(), ModeSeen::Unavailable);
        assert!(book.times_maps().is_empty());
        assert!(book.times_take_pending().is_empty());
        assert_eq!(book.times_maps_changed(), before + 1);
    }

    /// A decision of nothing borrows the state for no change; each decision takes its effect, and
    /// a zone that is unrepaired stays so under a later set of rows. Breaks: count an empty
    /// decision; let rows replace an unrepaired zone; keep a zone that went.
    #[test]
    fn apply_counts_only_a_decision_and_keeps_an_unrepaired_zone_unrepaired() {
        let dir = tempfile::tempdir().unwrap();
        let book = ready_book(&dir);
        let start = book.times_changes_for_tests();
        book.times_apply(Vec::new());
        assert_eq!(book.times_changes_for_tests(), start);
        book.times_apply(vec![
            (id("a-test"), Decided::Rows(Arc::default())),
            (id("b-test"), Decided::Unrepaired("a cause".into())),
        ]);
        book.times_apply(vec![(id("b-test"), Decided::Rows(Arc::default()))]);
        assert_eq!(book.times_known(&id("b-test")), Some(None));
        assert!(matches!(book.times_known(&id("a-test")), Some(Some(_))));
        book.times_apply(vec![(id("a-test"), Decided::Gone)]);
        assert_eq!(book.times_known(&id("a-test")), None);
        assert!(book.times_maps().is_empty(), "no zone has rows in a map");
        assert_eq!(book.times_maps_changed(), 4);
    }
}
