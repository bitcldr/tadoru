//! The reach of a test into the stops of the book of the zones.

use std::sync::Arc;

use super::ZoneBook;

impl ZoneBook {
    /// Stop `id` for `reason`, as a test that seeds a stop does, and give back the reason that it
    /// held before, if any.
    pub(in crate::command) fn stop_for_tests(
        &self,
        id: zone::ZoneId,
        reason: Arc<str>,
    ) -> Option<Arc<str>> {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, reason)
    }

    /// Lift the stop of `id`, and give back its reason, if it was stopped.
    pub(in crate::command) fn unstop_for_tests(&self, id: &zone::ZoneId) -> Option<Arc<str>> {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id)
    }

    /// Lift every stop.
    pub(in crate::command) fn clear_stops_for_tests(&self) {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Whether no zone is held stopped.
    pub(in crate::command) fn stops_empty_for_tests(&self) -> bool {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    /// Forget every cause of a stop for a difference.
    pub(in crate::command) fn differing_clear_for_tests(&self) {
        self.differing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}
