//! What a later look at a zone still has to write before it counts any time.
//!
//! A wait is time over which each server showed the new thing. A look breaks that where it saw
//! something old, or where time passed that no look can speak for. Such a fact has to reach the
//! row of the wait. Where its write did not end, the fact stands here as a debt of the zone.
//!
//! **What a debt holds.** Five things, each on its own:
//!
//! - `key`: the key with which the first DS wait ended is not ready any more, because a server went
//!   back. The look takes it away.
//! - `again`: each wait of the zone starts again, because a server showed something old, or because
//!   a look ended by a panic and nobody knows what it saw.
//! - `cut`: no wait of the zone counts the time since its last look.
//! - `unread`: the same, because a read said that nobody can speak for the zone. It stands apart, so
//!   that a look which began before that read does not pay it.
//! - `ds_ttl`: what the parent showed of the TTL of the DS sets and no write has stored. A wait for a DS
//!   is as long as the largest one, so a lost one lets a key go while a cache still has its DS.
//!
//! **Who sets it.** The writer of a look sets `key` and `again` *before* it writes what takes a key
//! back or starts a wait again, so a write that fails or panics leaves the debt. A write that the
//! store refuses or fails, of any kind, sets `cut`. The task sets `cut` for a zone that is new to
//! this run. A read sets `unread` for a zone that it does not give, before it gives up the lock of
//! the applier, also where it fails or panics, and the task does it where the thread of the read
//! panics. A panic of a look sets `again` and `cut`. The writer sets `ds_ttl` before each write that has
//! one.
//!
//! A server that did not confirm at the look before is no debt: the look cuts the waits for a step
//! itself, and owes only where that write does not end.
//!
//! **Who clears it.** Only the one that knows that the write it stands for ended. Each entry has a
//! number, and [`Debts::paid`] takes an entry away only while its number is the same. A look also
//! pays an `unread` only where its number is not newer than the look, so what a read sets while a
//! look runs stands until a later look. A `ds_ttl` has no number: it goes once a write stored no less.
//!
//! **What it stops.** Each write of a look passes one gate under the lock of the applier. While the
//! zone has a debt, the gate refuses a write that adds time to a wait, begins one, ends one or
//! deletes a row of the history. A write that takes time away goes on. A `ds_ttl` alone does not close the
//! gate. Each write of a wait takes it along in the same transaction, and a look counts with it, so no wait
//! gets a length that the disk has no TTL for.
//!
//! The debts are in memory alone. A crash of the process before the write loses what was seen, and
//! each start owes a `cut`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use state::DsTtlSeen;
use zone::ZoneId;

/// The number of one entry, which a payment of an earlier one does not take away.
pub(super) type Number = u64;

/// What one zone owes.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Debt {
    pub(super) key: Option<([u8; 32], Number)>,
    pub(super) again: Option<Number>,
    pub(super) cut: Option<Number>,
    pub(super) unread: Option<Number>,
    pub(super) ds_ttl: DsTtlSeen,
}

#[derive(Debug, Default)]
struct Held {
    zones: HashMap<ZoneId, Debt>,
    last: Number,
}

impl Held {
    fn next(&mut self) -> Number {
        self.last += 1;
        self.last
    }
}

/// The debts of each zone, shared by the task and the writes of its looks.
#[derive(Debug, Clone, Default)]
pub(super) struct Debts(Arc<Mutex<Held>>);

impl Debts {
    fn held(&self) -> MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn of(&self, zone: &ZoneId) -> Debt {
        self.held().zones.get(zone).copied().unwrap_or_default()
    }

    pub(super) fn is_open(&self, zone: &ZoneId) -> bool {
        let debt = self.of(zone);
        debt.key.is_some() || debt.again.is_some() || debt.cut.is_some() || debt.unread.is_some()
    }

    /// The number of the last entry. An entry that is made later has a larger one.
    pub(super) fn last(&self) -> Number {
        self.held().last
    }

    /// Owe a cut. It has a number of its own each time, so a payment that began before does not
    /// take it away.
    pub(super) fn cut(&self, zone: &ZoneId) {
        let mut held = self.held();
        let number = held.next();
        held.zones.entry(zone.clone()).or_default().cut = Some(number);
    }

    /// Owe a cut that no look which runs now pays.
    pub(super) fn unread(&self, zone: &ZoneId) {
        let mut held = self.held();
        let number = held.next();
        held.zones.entry(zone.clone()).or_default().unread = Some(number);
    }

    /// Owe a start again. `None` where one stands already, which only its payment takes away.
    pub(super) fn again(&self, zone: &ZoneId) -> Option<Number> {
        let mut held = self.held();
        let number = held.next();
        let debt = held.zones.entry(zone.clone()).or_default();
        match debt.again {
            Some(_) => None,
            None => {
                debt.again = Some(number);
                Some(number)
            }
        }
    }

    /// Owe that `key` is taken back. `None` where a key is owed already.
    pub(super) fn key(&self, zone: &ZoneId, key: [u8; 32]) -> Option<Number> {
        let mut held = self.held();
        let number = held.next();
        let debt = held.zones.entry(zone.clone()).or_default();
        match debt.key {
            Some(_) => None,
            None => {
                debt.key = Some((key, number));
                Some(number)
            }
        }
    }

    /// Owe `seen` beside what is owed already, and give both. The write that comes now has to store them.
    pub(super) fn ds_ttl(&self, zone: &ZoneId, seen: DsTtlSeen) -> DsTtlSeen {
        let mut held = self.held();
        if !seen.is_seen() && !held.zones.contains_key(zone) {
            return seen;
        }
        let debt = held.zones.entry(zone.clone()).or_default();
        debt.ds_ttl = debt.ds_ttl.with(seen);
        debt.ds_ttl
    }

    /// A write stored `stored`, so it is owed no more where no more than that is owed.
    pub(super) fn ds_ttl_stored(&self, zone: &ZoneId, stored: DsTtlSeen) {
        let mut held = self.held();
        if let Some(debt) = held.zones.get_mut(zone)
            && debt.ds_ttl.with(stored) == stored
        {
            debt.ds_ttl = DsTtlSeen::default();
        }
    }

    /// Take away the entry `number` of `zone`, because what it stands for is written.
    pub(super) fn paid(&self, zone: &ZoneId, number: Number) {
        let mut held = self.held();
        let Some(debt) = held.zones.get_mut(zone) else {
            return;
        };
        if debt.key.is_some_and(|(_, standing)| standing == number) {
            debt.key = None;
        }
        if debt.again == Some(number) {
            debt.again = None;
        }
        if debt.cut == Some(number) {
            debt.cut = None;
        }
        if debt.unread == Some(number) {
            debt.unread = None;
        }
    }
}
