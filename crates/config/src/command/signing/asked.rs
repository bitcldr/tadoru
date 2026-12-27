//! The zones whose next look at the parent cannot wait for its time, because an end of signing was
//! refused for what the last look showed or did not show. The set is in memory alone. It holds each
//! zone once, and the look task takes a zone out after a look that began after the last refusal.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use zone::ZoneId;

use crate::command::handles::SigningHandle;

/// The zones that ask for a look, each with the number of its last ask.
#[derive(Debug, Default)]
pub(super) struct Asked(Mutex<(u64, BTreeMap<ZoneId, u64>)>);

impl Asked {
    pub(super) fn ask(&self, zone: &ZoneId) {
        let mut book = self.book();
        book.0 += 1;
        let number = book.0;
        book.1.insert(zone.clone(), number);
    }

    fn book(&self) -> MutexGuard<'_, (u64, BTreeMap<ZoneId, u64>)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SigningHandle<'_> {
    /// The zones that ask for a look, each with the number of its ask, which [`Self::look_ended`]
    /// takes back.
    pub fn asked_looks(self) -> Vec<(ZoneId, u64)> {
        let book = self.manager.renewal_marks.asked.book();
        (book.1.iter())
            .map(|(zone, &number)| (zone.clone(), number))
            .collect()
    }

    /// A look at `zone` that began while its ask had `number` ended. A later ask stays.
    pub fn look_ended(self, zone: &ZoneId, number: u64) {
        let mut book = self.manager.renewal_marks.asked.book();
        if book.1.get(zone) == Some(&number) {
            book.1.remove(zone);
        }
    }

    /// Drop each ask of a zone that is not in `signed`, the zones that the looks read.
    pub fn keep_asked_looks(self, signed: &HashSet<&ZoneId>) {
        let mut book = self.manager.renewal_marks.asked.book();
        book.1.retain(|zone, _| signed.contains(zone));
    }
}
