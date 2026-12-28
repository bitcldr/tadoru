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

/// The wrong codes of each account, by its id.
#[derive(Debug, Default)]
pub(crate) struct Codes(Mutex<HashMap<String, Entry>>);

#[derive(Debug)]
struct Entry {
    /// The name of the account, for the health.
    name: String,
    /// The mark of the account when these codes came. A new password makes a new one, and the entry starts again
    /// with it, whichever way that password came.
    mark: AccountMark,
    /// When each check began that counts, the oldest first, with the number of its place. At most
    /// [`WRONG_CODES`].
    began: VecDeque<(u64, Instant)>,
    /// The number of the next place.
    next: u64,
    /// The wrong codes since the last good one, with no end in time.
    since_good: u32,
    /// Whether the alarm of these was given.
    told: bool,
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
        let entry = entries
            .entry(id.to_owned())
            .or_insert_with(|| Entry::new(name, mark));
        if entry.mark != *mark {
            // The numbers go on, so a place of the old mark never takes one of the new.
            *entry = Entry {
                next: entry.next,
                ..Entry::new(name, mark)
            };
        }
        entry
            .began
            .retain(|(_, began)| now.saturating_duration_since(*began) < WINDOW);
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
            .filter(|entry| entry.since_good >= ALARM)
            .map(|entry| (entry.name.clone(), entry.since_good))
            .collect();
        guessed.sort();
        guessed
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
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
            told: false,
        }
    }

    fn give_back(&mut self, number: u64) {
        self.began.retain(|(place, _)| *place != number);
    }

    fn count_wrong(&mut self) -> Option<u32> {
        self.since_good = self.since_good.saturating_add(1);
        let is_new = self.since_good >= ALARM && !self.told;
        self.told |= is_new;
        is_new.then_some(self.since_good)
    }
}

impl Place<'_> {
    /// The code was wrong, or another request used it first. The wrong codes since the last good one, where this one
    /// raises the alarm of the account.
    pub(crate) fn wrong(mut self) -> Option<u32> {
        self.settle(|entry, _| entry.count_wrong()).flatten()
    }

    /// The code was right, and its write is done. How many wrong codes came since the last good one. The codes of
    /// the last day still count.
    pub(crate) fn good(mut self) -> u32 {
        self.settle(|entry, number| {
            entry.give_back(number);
            entry.told = false;
            std::mem::take(&mut entry.since_good)
        })
        .unwrap_or_default()
    }

    /// Nothing says that the code was wrong, and nothing was written: a fault of the server, an account that
    /// changed, or an act that was refused.
    pub(crate) fn given_back(mut self) {
        self.settle(Entry::give_back);
    }

    /// Settle once, where the account still has the mark of this place.
    fn settle<T>(&mut self, end: impl FnOnce(&mut Entry, u64) -> T) -> Option<T> {
        let account = self.account.take()?;
        let mut entries = self.codes.locked();
        let entry = entries
            .get_mut(&account)
            .filter(|entry| entry.mark == self.mark)?;
        let ended = end(entry, self.number);
        if entry.began.is_empty() && entry.since_good == 0 {
            entries.remove(&account);
        }
        Some(ended)
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        // The next wrong code gives the alarm that this one can owe.
        self.settle(|entry, _| entry.since_good = entry.since_good.saturating_add(1));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
