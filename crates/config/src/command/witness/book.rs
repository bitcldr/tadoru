//! The book of the serial witness: the state of the witness that a writer changes with the gate
//! of the applier held.

use std::sync::Mutex;

/// The state of the serial witness behind the gate of the applier, which only a turn of the held
/// gate reaches. The serial witness itself, the copy of its serials and the doubts of the freeze
/// state stay on the manager: a reader reaches each of them with no gate.
#[derive(Default)]
pub(in crate::command) struct WitnessBook {
    /// Each quarantine row, with its `until`, its arc of old serials and its command, by apex in
    /// lowercased wire form, which [`crate::WitnessHandle::open_witness`](crate::WitnessHandle::open_witness) reads at the start. A leaf lock
    /// of its own, so a publish takes no lock of the witness (`command/witness/lists.rs`).
    whole_zone_times: Mutex<std::collections::BTreeMap<Vec<u8>, state::QuarantineRow>>,
    /// The apexes whose new history this process said, so each says it once (`command/witness/lists.rs`).
    histories_said: super::lists::Said,
}

impl WitnessBook {
    /// Keep `deadlines` as the whole map of quarantine rows, in place of the one before.
    pub(in crate::command) fn hold_whole_zone_times(
        &self,
        deadlines: std::collections::BTreeMap<Vec<u8>, state::QuarantineRow>,
    ) {
        *self
            .whole_zone_times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = deadlines;
    }

    /// Widen the whole-zone time of the apex of `row` with `row`, a quarantine row that a rekey of
    /// a copy writes under the lock of the applier, before the publish of the copy: the later
    /// deadline, the larger EXPIRE and both arcs of old serials. A start reads the rows of the store
    /// again, so a write that fails after this leaves a time that only asks for whole zones.
    pub(in crate::command) fn widen_whole_zone_time(&self, row: state::QuarantineRow) {
        let mut times = self
            .whole_zone_times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let widened = match times.remove(&row.apex) {
            Some(held) if held.until >= row.until => state::QuarantineRow {
                max_expire: held.max_expire.max(row.max_expire),
                old: held.old.with(row.old),
                ..held
            },
            Some(held) => state::QuarantineRow {
                max_expire: held.max_expire.max(row.max_expire),
                old: held.old.with(row.old),
                ..row
            },
            None => row,
        };
        times.insert(widened.apex.clone(), widened);
    }

    /// Keep `row` as the whole-zone time of its apex, in place of the one before: the row that the
    /// store holds after a write of a rekey.
    pub(in crate::command) fn hold_whole_zone_time(&self, row: state::QuarantineRow) {
        self.whole_zone_times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(row.apex.clone(), row);
    }

    /// Run `f` over the quarantine rows with the leaf lock of the map held, which `f` holds as
    /// long as it runs: it takes no other lock of the manager.
    pub(in crate::command) fn with_whole_zone_times<R>(
        &self,
        f: impl FnOnce(&std::collections::BTreeMap<Vec<u8>, state::QuarantineRow>) -> R,
    ) -> R {
        f(&self
            .whole_zone_times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Whether `apex` (lowercased wire form) is new in the set of the apexes whose new history this
    /// process said: `true` once for each apex, so its line goes out once.
    pub(in crate::command) fn say_history(&self, apex: &[u8]) -> bool {
        self.histories_said
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(apex.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::WitnessBook;

    #[test]
    fn a_history_is_said_once_for_each_apex() {
        let book = WitnessBook::default();
        assert!(book.say_history(b"\x01a\x00"));
        assert!(!book.say_history(b"\x01a\x00"));
        assert!(book.say_history(b"\x01b\x00"));
    }
}
