//! A fixture for the tests of another crate, such as the writer of the key set, which must see
//! the entries of a removed key leave the book. No path of production calls it.

use super::{NotBooked, Replays, Truncation, TsigKey, TsigMac};

impl Replays {
    /// Enter the full MAC of a request that `key` signed, as the check of a request does after its
    /// MAC and its time passed. The same step as that entry, with no check before it.
    // The gate of the module, again on the hook, so that a reader of this file alone sees it.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn enter_for_tests(
        &self,
        key: &TsigKey,
        mac: &TsigMac,
        time_signed: u64,
        fudge: u16,
        now: u64,
    ) -> Result<(), NotBooked> {
        self.enter(key, mac, time_signed, fudge, now, Truncation::Taken)
    }
}
