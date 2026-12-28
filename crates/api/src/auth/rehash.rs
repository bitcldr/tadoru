//! The new hashes of the passwords that run now, one for each account, and the lines of the log about them.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How long the log says nothing more of one end at one account.
const QUIET: Duration = Duration::from_secs(60 * 60);

/// How the new hash of a password ended, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum End {
    /// The account has the new one.
    Renewed,
    /// No place for a hash came in time.
    NoPlace,
    /// The password could not be hashed.
    NotHashed,
    /// The store did not write it, or did not say in time what the account has.
    NotStored,
}

/// Which accounts get a new hash now, and what the log said of each one lately.
#[derive(Debug, Default)]
pub(crate) struct Rehashes(Mutex<Books>);

#[derive(Debug, Default)]
struct Books {
    running: HashSet<String>,
    /// The time of the last line for each account and end. Only a good login adds one, so a stranger cannot
    /// fill it, and each new line drops the ones that are older than [`QUIET`].
    said: HashMap<(String, End), Instant>,
}

/// The one new hash of an account. Its drop lets the next one begin.
#[derive(Debug)]
pub(crate) struct Turn {
    of: Arc<Rehashes>,
    account: String,
}

impl Rehashes {
    /// The turn of the account with the id `account`, or `None` while a new hash of it runs.
    pub(crate) fn turn(self: &Arc<Self>, account: &str) -> Option<Turn> {
        let is_first = self.locked().running.insert(account.to_owned());
        is_first.then(|| Turn {
            of: Arc::clone(self),
            account: account.to_owned(),
        })
    }

    /// Whether a new hash of `account` runs, for a test. A release build of the tests has none that asks.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn runs(&self, account: &str) -> bool {
        self.locked().running.contains(account)
    }

    fn locked(&self) -> MutexGuard<'_, Books> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Turn {
    /// Whether the log has a line for `end` now: one an hour for each account and end. So a store that refuses
    /// each write for a day gives no line for each login.
    pub(crate) fn has_line(&self, end: End, now: Instant) -> bool {
        let mut books = self.of.locked();
        let is_quiet = |at: &Instant| now.saturating_duration_since(*at) < QUIET;
        books.said.retain(|_, at| is_quiet(at));
        let key = (self.account.clone(), end);
        match books.said.contains_key(&key) {
            true => false,
            false => books.said.insert(key, now).is_none(),
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.of.locked().running.remove(&self.account);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// One new hash of an account runs at a time, and the end of it lets the next one begin.
    /// Breaks: a second turn beside the first. The turn stays after its end. One account holds another.
    #[test]
    fn one_new_hash_of_an_account_runs_at_a_time() {
        let all = Arc::new(Rehashes::default());
        let first = all.turn("a").unwrap();
        assert!(all.turn("a").is_none());
        assert!(all.turn("b").is_some());
        drop(first);
        assert!(all.turn("a").is_some());
    }

    /// The log has one line an hour for each account and each end, and the entries go after the hour.
    /// Breaks: a line each time. One end hides another. One account hides another. The entries stay.
    #[test]
    fn the_log_has_one_line_an_hour_for_each_end() {
        let (all, start) = (Arc::new(Rehashes::default()), Instant::now());
        let at = |minutes: u64| start + Duration::from_secs(minutes * 60);
        let (a, b) = (all.turn("a").unwrap(), all.turn("b").unwrap());
        assert!(a.has_line(End::NotStored, at(0)));
        assert!(!a.has_line(End::NotStored, at(1)));
        assert!(a.has_line(End::NoPlace, at(1)));
        assert!(b.has_line(End::NotStored, at(1)));
        // A line that did not go out does not make the quiet longer.
        assert!(!a.has_line(End::NotStored, at(59)));
        assert!(a.has_line(End::NotStored, at(60)));
        assert!(!a.has_line(End::NotStored, at(61)));
        assert!(b.has_line(End::Renewed, at(200)));
        assert_eq!(all.locked().said.len(), 1);
    }
}
