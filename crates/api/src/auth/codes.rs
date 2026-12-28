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
use std::sync::Mutex;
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
    /// The name of the account, for the health.
    name: String,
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

/// The place of one code in the count, from before its check. Where nothing settles it, it stays a wrong code.
#[derive(Debug)]
#[must_use = "a place that is not settled counts as a wrong code"]
pub(crate) struct Place<'a> {
    codes: &'a Codes,
    /// Empty once the place is settled.
    account: Option<String>,
    mark: AccountMark,
    number: u64,
}

impl Codes {
    /// Take a place for a code of the account `id`, called `name`, whose password was right under `mark`. Where the
    /// count is full, how long until the oldest wrong code no longer counts.
    pub(crate) fn begin(
        &self,
        (id, name): (&str, &str),
        mark: &AccountMark,
        now: Instant,
    ) -> Result<Place<'_>, Duration> {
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
            of_account.push(Entry::new(name, mark));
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
            codes: self,
            account: Some(id.to_owned()),
            mark: mark.clone(),
            number,
        })
    }

    /// The name and the wrong codes since the last good one of each account that raised its alarm, by name.
    pub(crate) fn guessed(&self) -> Vec<(String, u32)> {
        let mut guessed: Vec<_> = self
            .locked()
            .values()
            .flatten()
            .filter(|entry| entry.since_good >= ALARM)
            .map(|entry| (entry.name.clone(), entry.since_good))
            .collect();
        guessed.sort();
        guessed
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
    fn new(name: &str, mark: &AccountMark) -> Self {
        Self {
            name: name.to_owned(),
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

    fn count_wrong(&mut self) {
        self.since_good = self.since_good.saturating_add(1);
        if self.since_good >= ALARM && !self.reached {
            self.reached = true;
            self.owed = Some(self.since_good);
        }
    }
}

impl Place<'_> {
    /// The code was wrong, or another request used it first.
    pub(crate) fn wrong(mut self) {
        self.settle(|entry, _| entry.count_wrong());
    }

    /// The code was right, and its write is done. How many wrong codes came since the last good one. The codes of
    /// the last day still count.
    pub(crate) fn good(mut self) -> u32 {
        self.settle(|entry, number| {
            entry.give_back(number);
            entry.reached = false;
            std::mem::take(&mut entry.since_good)
        })
        .unwrap_or_default()
    }

    /// Nothing says that the code was wrong, and nothing was written: a fault of the server, an account that
    /// changed, or an act that was refused.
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

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.settle(|entry, _| entry.count_wrong());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
