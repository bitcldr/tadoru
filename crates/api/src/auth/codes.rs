//! The wrong codes of the second factor of each account, over every address.
//!
//! A person who has the password can guess codes, so an account takes at most [`WRONG_CODES`] wrong ones in
//! [`WINDOW`]. A code counts as wrong from the moment that its check begins, and only a right one, or a fault of the
//! server, gives its place back. So a flood of guesses at once gets no more checks, and a caller that hangs up
//! gets no free one. That is the opposite of a reservation of a password, which counts nothing where it is dropped.
//!
//! An entry comes only after the right password of an account with a factor, so no stranger makes one, and nothing
//! drops one that still counts. A restart forgets them.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use state::AccountMark;

/// The most wrong codes of an account in [`WINDOW`]. Three codes of a million are good at each moment, so a guesser
/// has a chance of about one percent in a year.
pub(crate) const WRONG_CODES: usize = 10;

/// How long a wrong code counts.
pub(crate) const WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// The wrong codes since the last good one that raise the alarm of an account.
pub(crate) const ALARM: u32 = 10;

/// The wrong codes of each account, by its id. An account has one entry for each mark that it had when a code came,
/// because a request can come late with the mark of before, and no mark says which one is newer. So a late request
/// fills the count of its own mark, and takes nothing from the one of now.
#[derive(Debug, Default)]
pub(crate) struct Codes(Mutex<HashMap<String, Vec<Entry>>>);

#[derive(Debug)]
struct Entry {
    /// The mark of the account when these codes came. A new password makes a new one, so the count starts again
    /// with it, whichever way that password came.
    mark: AccountMark,
    /// When each check began that counts, the oldest first, with the number of its place. At most
    /// [`WRONG_CODES`].
    began: VecDeque<(u64, Instant)>,
    /// The number of the next place.
    next: u64,
    /// The wrong codes since the last good one, with no end in time.
    since_good: u32,
    /// Whether these reached the alarm.
    reached: bool,
    /// The wrong codes when they reached the alarm, until [`Codes::alarm`] takes it.
    owed: Option<u32>,
}

/// The place of one code in the count, from before its check. Where nothing settles it, it stays a wrong code, but
/// for one that the check found right.
#[derive(Debug)]
#[must_use = "a place that is not settled counts as a wrong code"]
pub(crate) struct Place {
    codes: Arc<Codes>,
    /// Empty once the place is settled.
    account: Option<String>,
    mark: AccountMark,
    number: u64,
    /// Whether the code was right. The place then goes back where nothing settles it, because the code is no guess.
    is_right: bool,
    /// Whether a wrong code counts for the alarm too.
    alarms: bool,
}

impl Codes {
    /// Take a place for a code of the account `id`, whose password was right under `mark`. Where the
    /// count is full, how long until the oldest wrong code no longer counts.
    pub(crate) fn begin(
        self: &Arc<Self>,
        id: &str,
        mark: &AccountMark,
        now: Instant,
    ) -> Result<Place, Duration> {
        let mut entries = self.locked();
        let of_account = entries.entry(id.to_owned()).or_default();
        // An entry of another mark goes when its last code no longer counts. A request that is late by a day does
        // not exist, so this takes no count of the mark of now.
        of_account.retain_mut(|entry| {
            entry.end_old(now);
            entry.mark == *mark || !entry.began.is_empty() || entry.owed.is_some()
        });
        let at = of_account.iter().position(|entry| entry.mark == *mark);
        let at = at.unwrap_or_else(|| {
            of_account.push(Entry::new(mark));
            of_account.len() - 1
        });
        let entry = &mut of_account[at];
        if let Some((_, oldest)) = entry.began.front()
            && entry.began.len() >= WRONG_CODES
        {
            return Err(WINDOW.saturating_sub(now.saturating_duration_since(*oldest)));
        }
        let number = entry.next;
        entry.next += 1;
        entry.began.push_back((number, now));
        Ok(Place {
            codes: Arc::clone(self),
            account: Some(id.to_owned()),
            mark: mark.clone(),
            number,
            is_right: false,
            alarms: true,
        })
    }

    /// The account `id` with this mark proved itself with a recovery code, which takes no place. How many wrong codes
    /// came since the last good one. The codes of the last day still count.
    pub(crate) fn recovered(&self, id: &str, mark: &AccountMark) -> u32 {
        let mut entries = self.locked();
        let Some(of_account) = entries.get_mut(id) else {
            return 0;
        };
        let wrong = of_account
            .iter_mut()
            .find(|entry| entry.mark == *mark)
            .map(Entry::take_good)
            .unwrap_or_default();
        if of_account.iter().all(Entry::is_empty) {
            entries.remove(id);
        }
        wrong
    }

    /// The wrong codes since the last good one of each account that reached [`ALARM`], with its id and the mark that it
    /// had. The caller asks whether the account still has that mark, because no entry hears of a new password or of an
    /// account that went.
    pub(crate) fn guessed(&self) -> Vec<(String, AccountMark, u32)> {
        let entries = self.locked();
        entries
            .iter()
            .flat_map(|(id, of_account)| of_account.iter().map(move |entry| (id, entry)))
            .filter(|(_, entry)| entry.since_good >= ALARM)
            .map(|(id, entry)| (id.clone(), entry.mark.clone(), entry.since_good))
            .collect()
    }

    /// Take the alarm that the account `id` owes: its wrong codes since the last good one, when they reached
    /// [`ALARM`]. A check that nothing settled can be the one that reached it, so the caller looks before each code
    /// of the account and after each wrong one. A good code in between takes no alarm away.
    pub(crate) fn alarm(&self, id: &str) -> Option<u32> {
        let mut entries = self.locked();
        let of_account = entries.get_mut(id)?;
        let owed = of_account.iter_mut().find_map(|entry| entry.owed.take());
        if of_account.iter().all(Entry::is_empty) {
            entries.remove(id);
        }
        owed
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<Entry>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Entry {
    fn new(mark: &AccountMark) -> Self {
        Self {
            mark: mark.clone(),
            began: VecDeque::new(),
            next: 0,
            since_good: 0,
            reached: false,
            owed: None,
        }
    }

    /// Whether nothing of it counts.
    fn is_empty(&self) -> bool {
        self.began.is_empty() && self.since_good == 0 && self.owed.is_none()
    }

    fn end_old(&mut self, now: Instant) {
        self.began
            .retain(|(_, began)| now.saturating_duration_since(*began) < WINDOW);
    }

    fn give_back(&mut self, number: u64) {
        self.began.retain(|(place, _)| *place != number);
    }

    fn take_good(&mut self) -> u32 {
        self.reached = false;
        std::mem::take(&mut self.since_good)
    }

    fn count_wrong(&mut self, alarms: bool) {
        if !alarms {
            return;
        }
        self.since_good = self.since_good.saturating_add(1);
        if self.since_good >= ALARM && !self.reached {
            self.reached = true;
            self.owed = Some(self.since_good);
        }
    }
}

impl Place {
    /// The code is the first one of a seed that this person got a moment ago. A wrong one counts in the limit, and
    /// not for the alarm: a typing error at the own phone is no guess at the account.
    pub(crate) fn of_a_new_seed(mut self) -> Self {
        self.alarms = false;
        self
    }

    /// The check found the code right. Its write settles the place.
    pub(crate) fn found_right(&mut self) {
        self.is_right = true;
    }

    /// The code was wrong, or another request used it first.
    pub(crate) fn wrong(mut self) {
        let alarms = self.alarms;
        self.settle(|entry, _| entry.count_wrong(alarms));
    }

    /// The code was right, and its write is done. How many wrong codes came since the last good one. The codes of
    /// the last day still count.
    pub(crate) fn good(mut self) -> u32 {
        self.settle(|entry, number| {
            entry.give_back(number);
            entry.take_good()
        })
        .unwrap_or_default()
    }

    /// Nothing says that the code was wrong: a fault of the server, or a factor that went.
    pub(crate) fn given_back(mut self) {
        self.settle(Entry::give_back);
    }

    /// Settle once, in the entry of the mark of this place.
    fn settle<T>(&mut self, end: impl FnOnce(&mut Entry, u64) -> T) -> Option<T> {
        let account = self.account.take()?;
        let mut entries = self.codes.locked();
        let of_account = entries.get_mut(&account)?;
        let entry = of_account
            .iter_mut()
            .find(|entry| entry.mark == self.mark)?;
        let ended = end(entry, self.number);
        if of_account.iter().all(Entry::is_empty) {
            entries.remove(&account);
        }
        Some(ended)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let (is_right, alarms) = (self.is_right, self.alarms);
        self.settle(|entry, number| match is_right {
            true => entry.give_back(number),
            false => entry.count_wrong(alarms),
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
